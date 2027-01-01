/*******************************************************************************
 * libretroshare/src/pqi: pqissl.cc                                            *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2004-2006 by Robert Fernie <retroshare@lunamutt.com>              *
 * Copyright (C) 2015-2018  Gioacchino Mazzurco <gio@retroshare.cc>             *
 *                                                                             *
 * This program is free software: you can redistribute it and/or modify        *
 * it under the terms of the GNU Lesser General Public License as              *
 * published by the Free Software Foundation, either version 3 of the          *
 * License, or (at your option) any later version.                             *
 *                                                                             *
 * This program is distributed in the hope that it will be useful,             *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of              *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the                *
 * GNU Lesser General Public License for more details.                         *
 *                                                                             *
 * You should have received a copy of the GNU Lesser General Public License    *
 * along with this program. If not, see <https://www.gnu.org/licenses/>.       *
 *                                                                             *
 *******************************************************************************/
#include "pqi/pqissl.h"
#include "pqi/pqinetwork.h"
#include "pqi/sslfns.h"

#include "util/rsnet.h"
#include "util/rsdebug.h"
#include "util/rsstring.h"

#include <unistd.h>
#include <errno.h>
#ifndef WINDOWS_SYS
#include <poll.h>
#endif
#include <openssl/err.h>

#include "pqi/pqissllistener.h"
#include "pqi/pqissludp.h"
#include "pqi/pqiechoprobe.h"

#include "pqi/p3linkmgr.h"
#include "retroshare/rspeers.h"
#include <retroshare/rsdht.h>
#include <retroshare/rsbanlist.h>

#include "rsserver/p3face.h"
#include "pqi/pqiperson.h"

static struct RsLog::logInfo pqisslzoneInfo = {RsLog::Default, "pqisslzone"};
#define pqisslzone &pqisslzoneInfo

/*********
#define WAITING_NOT            0
#define WAITING_LOCAL_ADDR     1  
#define WAITING_REMOTE_ADDR    2  
#define WAITING_SOCK_CONNECT   3
#define WAITING_SSL_CONNECTION 4
#define WAITING_SSL_AUTHORISE  5
#define WAITING_FAIL_INTERFACE 6

#define PQISSL_PASSIVE  0x00
#define PQISSL_ACTIVE   0x01

const int PQISSL_LOCAL_FLAG = 0x01;
const int PQISSL_REMOTE_FLAG = 0x02;
const int PQISSL_UDP_FLAG = 0x02;
***********/

//#define PQISSL_DEBUG 		1
//#define PQISSL_LOG_DEBUG 	1
//#define PQISSL_LOG_DEBUG2 	1

static const int PQISSL_MAX_READ_ZERO_COUNT = 20;
static const rstime_t PQISSL_MAX_READ_ZERO_TIME = 15; // 15 seconds of no data => reset. (atm HeartBeat pkt sent 5 secs)

static const int PQISSL_SSL_CONNECT_TIMEOUT = 30;

/* A close counts as "right after authentication" within this many seconds of
 * the handshake (a close_notify takes PQISSL_MAX_READ_ZERO_TIME to be acted
 * upon; the heartbeat watchdog cuts a silent link only after 60 s, from
 * pqiperson, so it never comes through here). */
static const rstime_t PQISSL_EARLY_CLOSE_WINDOW = 30;
/* Consecutive early closes before the peer is reported as refusing us. */
static const uint32_t PQISSL_EARLY_CLOSE_THRESHOLD = 3;

/********** PQI SSL STUFF ******************************************
 *
 * A little note on the notifyEvent(FAILED)....
 *
 * this is called from 
 * (1) reset if needed!
 * (2) Determine_Remote_Address (when all options have failed).
 *
 * reset() is only called when a TCP/SSL connection has been
 * established, and there is an error. If there is a failed TCP 
 * connection, then an alternative address can be attempted.
 *
 * reset() is called from
 * (1) destruction.
 * (2) disconnect()
 * (3) bad waiting state.
 *
 * // TCP/or SSL connection already established....
 * (5) pqissl::SSL_Connection_Complete() <- okay -> cos we made a TCP connection already.
 * (6) pqissl::accept() <- okay cos something went wrong.
 * (7) moretoread()/cansend() <- okay cos 
 *
 */

pqissl::pqissl(pqissllistener *l, PQInterface *parent, p3LinkMgr *lm) :
    NetBinInterface(parent, parent->PeerId()),
    mLinkMgr(lm), pqil(l), mSslMtx("pqissl"), active(false), certvalid(false),
    mCertCheckPending(false),
    waiting(WAITING_NOT), sslmode(PQISSL_ACTIVE), ssl_connection(NULL),
    sockfd(-1), readpkt(NULL), pktlen(0), total_len(0), attempt_ts(0),
    n_read_zero(0), mReadZeroTS(0), mAcceptTS(0), mReceivedSinceAccept(false),
    mEarlyCloseCount(0), ssl_connect_timeout(0), mConnectDelay(0),
    mConnectTS(0), mConnectTimeout(0), mTimeoutTS(0)
{ sockaddr_storage_clear(remote_addr); }

	pqissl::~pqissl()
{ 
  	rslog(RSL_ALERT, pqisslzone, 
	    "pqissl::~pqissl -> destroying pqissl");
	stoplistening(); /* remove from pqissllistener only */

	rslog(RSL_ALERT, pqisslzone, "pqissl::~pqissl() -> calling reset()");
	reset(); 
	return;
}


/********** Implementation of NetInterface *************************/

int	pqissl::connect(const struct sockaddr_storage &raddr)
{
	RS_STACK_MUTEX(mSslMtx);

	remote_addr = raddr;
	return ConnectAttempt();
}

// tells pqilistener to listen for us.
int	pqissl::listen()
{
	if (pqil)
	{
		return pqil -> addlistenaddr(PeerId(), this);
	}
	return 0;
}

int 	pqissl::stoplistening()
{
	if (pqil)
	{
		pqil -> removeListenPort(PeerId());
	}
	return 1;
}

int 	pqissl::disconnect()
{
	rslog(RSL_ALERT, pqisslzone, "pqissl::disconnect() -> calling reset()");
	return reset();
}

int pqissl::getConnectAddress(struct sockaddr_storage &raddr) 
{
	RsStackMutex stack(mSslMtx); /**** LOCKED MUTEX ****/

	raddr = remote_addr;
	// TODO.
	return (!sockaddr_storage_isnull(remote_addr));
}

/* BinInterface version of reset() for pqistreamer */
int 	pqissl::close() 
{
	rslog(RSL_ALERT, pqisslzone, "pqissl::close() -> calling reset()");
	return reset();
}

// put back on the listening queue.
int 	pqissl::reset()
{
	RS_STACK_MUTEX(mSslMtx);
	return reset_locked();
}

int pqissl::reset_locked()
{
	std::string outLog;
	bool neededReset = false;

	if (active) noteLinkDown_locked(); // incoming damping bookkeeping

	
	/* a reset shouldn't cause us to stop listening 
	 * only reasons for stoplistening() are;
	 *
	 * (1) destruction.
	 * (2) connection.
	 * (3) WillListen state change
	 *
	 */

	outLog += "pqissl::reset():" + PeerId().toStdString();
	rs_sprintf_append(outLog, " (A: %d", (int) active);
	rs_sprintf_append(outLog, " FD: %d", sockfd);
	rs_sprintf_append(outLog, " W: %d",  waiting);
	rs_sprintf_append(outLog, " SSL: %p) ", ssl_connection);
#ifdef PQISSL_LOG_DEBUG 
	outLog += "\n";
#endif


	if (ssl_connection != NULL)
	{
		//outLog << "pqissl::reset() Shutting down SSL Connection";
		//outLog << std::endl;
		SSL_shutdown(ssl_connection);
		SSL_free (ssl_connection);

		neededReset = true;	
	}

	if (sockfd > 0)
	{
#ifdef PQISSL_LOG_DEBUG 
		outLog += "pqissl::reset() Shutting down (active) socket\n";
#endif
		PqiEchoProbe::instance().clearSocket(PeerId(),sockfd) ;	// debugging probe, off by default
		net_internal_close(sockfd);
		sockfd = -1;
		neededReset = true;	
	}
	active = false;
	sockfd = -1;
	waiting = WAITING_NOT;
	ssl_connection = NULL;
	n_read_zero = 0;
	mReadZeroTS = 0;
	mAcceptTS = 0;
	total_len = 0 ;
	mTimeoutTS = 0;
	// The peer stays marked in mLinkMgr: closing a link does not check it, and
	// the peer may have another one.
	mCertCheckPending = false;

	if (neededReset)
	{
#ifdef PQISSL_LOG_DEBUG 
		outLog += "pqissl::reset() Reset Required!\n";
		outLog += "pqissl::reset() Will Attempt notifyEvent(FAILED)\n";
#endif
	}

#ifdef PQISSL_LOG_DEBUG2
	rslog(RSL_ALERT, pqisslzone, outLog);
#endif

	// notify people of problem!
	// but only if we really shut something down.
	if (neededReset)
	{
		// clean up the streamer 
		if (parent())
		{
			struct sockaddr_storage addr;
			sockaddr_storage_clear(addr);
			parent() -> notifyEvent(this, NET_CONNECT_FAILED, addr);
		}
	}
	return 1;
}

bool pqissl::connect_parameter(uint32_t type, uint32_t value)
{
#ifdef PQISSL_LOG_DEBUG
	std::cerr << "pqissl::connect_parameter() Peer: " << PeerId();
#endif

	switch(type)
	{
	case NET_PARAM_CONNECT_DELAY:
	{
#ifdef PQISSL_LOG_DEBUG
		std::cerr << " DELAY: " << value << std::endl;
#endif
		RS_STACK_MUTEX(mSslMtx);
		mConnectDelay = value;
		return true;
	}
	case NET_PARAM_CONNECT_TIMEOUT:
	{
#ifdef PQISSL_LOG_DEBUG
		std::cerr << " TIMEOUT: " << value << std::endl;
#endif
		RS_STACK_MUTEX(mSslMtx);
		mConnectTimeout = value;
		return true;
	}
	default:
	{
#ifdef PQISSL_LOG_DEBUG
		std::cerr << " type: " << type << " value: " << value << std::endl;
#endif
		return false;
	}
	}
}


/********** End of Implementation of NetInterface ******************/
/********** Implementation of BinInterface **************************
 * Only status() + tick() are here ... as they are really related
 * to the NetInterface, and not the BinInterface,
 *
 */

void pqissl::getCryptoParams(RsPeerCryptoParams& params)
{
	RsStackMutex stack(mSslMtx); /**** LOCKED MUTEX ****/

	if(active)
	{
		params.connexion_state = 1 ;

		char *desc = SSL_CIPHER_description(SSL_get_current_cipher(ssl_connection), NULL, 0);
		params.cipher_name = std::string(desc);
		OPENSSL_free(desc);
	}
	else
	{
		params.connexion_state = 0 ;
		params.cipher_name.clear() ;
	}
}

bool pqissl::actAsServer()
{
	return mActAsServer; // no lock: also called back from accept_locked()
}

bool pqissl::keepsOwnDialedLink()
{
	pqiperson *person = dynamic_cast<pqiperson*>(parent());
	return person && person->keepsOwnDialedLink();
}

/* returns ...
 * -1 if inactive.
 *  0 if connecting.
 *  1 if connected.
 */

int 	pqissl::status()
{
	RsStackMutex stack(mSslMtx); /**** LOCKED MUTEX ****/

#ifdef PQISSL_LOG_DEBUG 
	std::string out = "pqissl::status()";

	if (active)
	{
		int alg;

		out += " active: \n";
		// print out connection.
		out += "Connected TO : " + PeerId().toStdString() + "\n";
		// print out cipher.
		rs_sprintf_append(out, "\t\tSSL Cipher:%s", SSL_get_cipher(ssl_connection));
		rs_sprintf_append(out, " (%d:%d)", SSL_get_cipher_bits(ssl_connection, &alg), alg);
		rs_sprintf_append(out, "Vers:%s\n\n", SSL_get_cipher_version(ssl_connection));
	}
	else
	{
		out += " Waiting for connection!\n";
	}

	rslog(RSL_DEBUG_BASIC, pqisslzone, out);
#endif

	if (active)
	{
		return 1;
	}
	else if (waiting > 0)
	{
		return 0;
	}
	return -1;
}

	// tick......
int	pqissl::tick()
{
	// there is no reason to lock pqissl mutex now 
	// we will lock the mutex later if we actually need to call to ConnectAttempt
	// RsStackMutex stack(mSslMtx); /**** LOCKED MUTEX ****/

	// pqistreamer::tick();

	// continue existing connection attempt.
	if (!active)
	{
		// if we are waiting.. continue the connection (only)
		if (waiting > 0)
		{
#ifdef PQISSL_LOG_DEBUG 
			rslog(RSL_DEBUG_BASIC, pqisslzone, "pqissl::tick() Continuing Connection Attempt!");
#endif
			// now lock pqissl mutex, that will take up to 10 ms
			RsStackMutex stack(mSslMtx); /**** LOCKED MUTEX ****/
			ConnectAttempt();
			return 1;
		}
	}
	else if (mCertCheckPending)
	{
		RS_STACK_MUTEX(mSslMtx);
		if (ssl_connection && mCertCheckPending)
		{
			bool stillPending = false;
			if (!checkPeerCertificate_locked(ssl_connection, stillPending))
				reset_locked();
			else if (!stillPending)
			{
				mCertCheckPending = false;
				mLinkMgr->setCertCheckPending(PeerId(), false);
			}
		}
	}
	return 1;
}

/********** End of Implementation of BinInterface ******************/
/********** Internals of SSL Connection ****************************/


int 	pqissl::ConnectAttempt()
{
	switch(waiting)
	{
		case WAITING_NOT:

			sslmode = PQISSL_ACTIVE; /* we're starting this one */

#ifdef PQISSL_LOG_DEBUG 
  	  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
			  "pqissl::ConnectAttempt() STATE = Not Waiting, starting connection");
#endif
			/* fallthrough */
		case WAITING_DELAY:

#ifdef PQISSL_LOG_DEBUG 
  	  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
			  "pqissl::ConnectAttempt() STATE = Waiting Delay, starting connection");
#endif
	
			return Delay_Connection();
			//return Initiate_Connection(); /* now called by Delay_Connection() */

			break;

		case WAITING_SOCK_CONNECT:

#ifdef PQISSL_LOG_DEBUG 
  	  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
			  "pqissl::ConnectAttempt() STATE = Waiting Sock Connect");
#endif

			return Initiate_SSL_Connection();
			break;

		case WAITING_SSL_CONNECTION:

#ifdef PQISSL_LOG_DEBUG 
  	  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
			  "pqissl::ConnectAttempt() STATE = Waiting SSL Connection");
#endif

			return Authorise_SSL_Connection();
			break;

		case WAITING_SSL_AUTHORISE:

#ifdef PQISSL_LOG_DEBUG 
  	  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
			  "pqissl::ConnectAttempt() STATE = Waiting SSL Authorise");
#endif

			return Authorise_SSL_Connection();
			break;
		case WAITING_FAIL_INTERFACE:

#ifdef PQISSL_LOG_DEBUG 
  	  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
			  "pqissl::ConnectAttempt() Failed - Retrying");
#endif

			return Failed_Connection();
			break;


		default:
  	  		rslog(RSL_ALERT, pqisslzone, 
		 "pqissl::ConnectAttempt() STATE = Unknown - calling reset()");

			reset_locked();
			break;
	}
  	rslog(RSL_ALERT, pqisslzone, "pqissl::ConnectAttempt() Unknown");

	return -1;
}


/****************************** FAILED ATTEMPT ******************************
 * Determine the Remote Address.
 *
 * Specifics:
 * TCP / UDP
 * TCP - check for which interface to use.
 * UDP - check for request proxies....
 *
 * X509 / XPGP - Same.
 *
 */

int 	pqissl::Failed_Connection()
{
#ifdef PQISSL_LOG_DEBUG 
	rslog(RSL_DEBUG_BASIC, pqisslzone, 
		"pqissl::ConnectAttempt() Failed - Notifying");
#endif

	if (parent())
	{
		struct sockaddr_storage addr;
		sockaddr_storage_clear(addr);
		parent() -> notifyEvent(this, NET_CONNECT_UNREACHABLE, addr);
	}

	waiting = WAITING_NOT;

	return 1;
}

/****************************** MAKE CONNECTION *****************************
 * Open Socket and Initiate Connection.
 *
 * Specifics:
 * TCP / UDP
 * TCP - socket()/connect()
 * UDP - tou_socket()/tou_connect()
 *
 * X509 / XPGP - Same.
 *
 */

int 	pqissl::Delay_Connection()
{
#ifdef PQISSL_LOG_DEBUG 
  	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::Delay_Connection() Attempting Outgoing Connection....");
#endif

	if (waiting == WAITING_NOT)
	{
		waiting = WAITING_DELAY;

		/* we cannot just jump to Initiate_Connection, 
  		 * but must switch to WAITING_DELAY for at least one cycle.
		 * to avoid deadlock between threads....
		 * ie. so the connection stuff is called from tick(), rather than connect()
		 */

		/* set Connection TS.
		 */
#ifdef PQISSL_LOG_DEBUG 
		{ 
			std::string out;
			rs_sprintf(out, "pqissl::Delay_Connection()  Delaying Connection to %s for %lu seconds", PeerId().toStdString(), mConnectDelay);
			rslog(RSL_DEBUG_BASIC, pqisslzone, out);
		}
#endif

		mConnectTS = time(NULL) + mConnectDelay;
		return 0;
	}
	else if (waiting == WAITING_DELAY)
	{
#ifdef PQISSL_LOG_DEBUG 
		{ 
			std::string out;
			rs_sprintf(out, "pqissl::Delay_Connection() Connection to %s starting in %ld seconds", PeerId().toStdString(), mConnectTS - time(NULL));
			rslog(RSL_DEBUG_BASIC, pqisslzone, out);
		}
#endif
		if (time(NULL) >= mConnectTS)
		{
			return Initiate_Connection();
		}
		return 0;
	}

  	rslog(RSL_WARNING, pqisslzone, 
	     "pqissl::Delay_Connection() Already Attempt in Progress!");
	return -1;
}


int pqissl::Initiate_Connection()
{
#ifdef PQISSL_DEBUG
	std::cerr << __PRETTY_FUNCTION__ << " "
	          << sockaddr_storage_tostring(remote_addr) << std::endl;
#endif

	int err;
	sockaddr_storage addr; sockaddr_storage_copy(remote_addr, addr);

	if(waiting != WAITING_DELAY)
	{
		std::cerr << __PRETTY_FUNCTION__ << " Already Attempt in Progress!"
		          << std::endl;
		return -1;
	}

	// open socket connection to addr.
	int osock = unix_socket(PF_INET6, SOCK_STREAM, 0);

#ifdef PQISSL_LOG_DEBUG 
	{
		std::string out;
		rs_sprintf(out, "pqissl::Initiate_Connection() osock = %d", osock);
		rslog(RSL_DEBUG_BASIC, pqisslzone, out);
	}
#endif

	if (osock < 0)
	{
		std::string out = "pqissl::Initiate_Connection() Failed to open socket!\n";
		out += "Socket Error:" + socket_errorType(rs_last_socket_error());
		rslog(RSL_WARNING, pqisslzone, out);

		net_internal_close(osock);
		waiting = WAITING_FAIL_INTERFACE;
		return -1;
	}

#ifdef PQISSL_LOG_DEBUG 
  	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::Initiate_Connection() Making Non-Blocking");
#endif

	err = unix_fcntl_nonblock(osock);
	if (err < 0)
	{
		std::string out;
		rs_sprintf(out, "pqissl::Initiate_Connection() Error: Cannot make socket NON-Blocking: %d", err);
		rslog(RSL_WARNING, pqisslzone, out);

		waiting = WAITING_FAIL_INTERFACE;
		net_internal_close(osock);
		return -1;
	}

	// Not fatal: without it the link only runs with Nagle, as it always did.
	unix_tcp_nodelay(osock);

	if (sockaddr_storage_isnull(addr))
	{
		rslog(RSL_WARNING, pqisslzone, "pqissl::Initiate_Connection() Invalid (0.0.0.0) Remote Address, Aborting Connect.");
		waiting = WAITING_FAIL_INTERFACE;
		net_internal_close(osock);
		return -1;
	}

#ifdef WINDOWS_SYS
	/* Set TCP buffer size for Windows systems */

	int sockbufsize = 0;
	int size = sizeof(int);

	err = getsockopt(osock, SOL_SOCKET, SO_RCVBUF, (char *)&sockbufsize, &size);
#ifdef PQISSL_DEBUG
	if (err == 0) {
		std::cerr << "pqissl::Initiate_Connection: Current TCP receive buffer size " << sockbufsize << std::endl;
	} else {
		std::cerr << "pqissl::Initiate_Connection: Error getting TCP receive buffer size. Error " << err << std::endl;
	}
#endif

	sockbufsize = 0;

	err = getsockopt(osock, SOL_SOCKET, SO_SNDBUF, (char *)&sockbufsize, &size);
#ifdef PQISSL_DEBUG
	if (err == 0) {
		std::cerr << "pqissl::Initiate_Connection: Current TCP send buffer size " << sockbufsize << std::endl;
	} else {
		std::cerr << "pqissl::Initiate_Connection: Error getting TCP send buffer size. Error " << err << std::endl;
	}
#endif

	sockbufsize = WINDOWS_TCP_BUFFER_SIZE;

	err = setsockopt(osock, SOL_SOCKET, SO_RCVBUF, (char *)&sockbufsize, sizeof(sockbufsize));
#ifdef PQISSL_DEBUG
	if (err == 0) {
		std::cerr << "pqissl::Initiate_Connection: TCP receive buffer size set to " << sockbufsize << std::endl;
	} else {
		std::cerr << "pqissl::Initiate_Connection: Error setting TCP receive buffer size. Error " << err << std::endl;
	}
#endif

	err = setsockopt(osock, SOL_SOCKET, SO_SNDBUF, (char *)&sockbufsize, sizeof(sockbufsize));
#ifdef PQISSL_DEBUG
	if (err == 0) {
		std::cerr << "pqissl::Initiate_Connection: TCP send buffer size set to " << sockbufsize << std::endl;
	} else {
		std::cerr << "pqissl::Initiate_Connection: Error setting TCP send buffer size. Error " << err << std::endl;
	}
#endif
#endif // WINDOWS_SYS

	/* Systems that supports dual stack sockets defines IPV6_V6ONLY and some set
	 * it to 1 by default. This enable dual stack socket on such systems.
	 * Systems which don't support dual stack (only Windows older then XP SP3)
	 * will support IPv6 only and not IPv4 */
#ifdef IPV6_V6ONLY
	int no = 0;
	err = rs_setsockopt( osock, IPPROTO_IPV6, IPV6_V6ONLY,
	                     reinterpret_cast<uint8_t*>(&no), sizeof(no) );
#ifdef PQISSL_DEBUG
	if (err) std::cerr << __PRETTY_FUNCTION__
	                   << " Error setting IPv6 socket dual stack: "
	                   << errno << " " << strerror(errno) << std::endl;
	else std::cerr << __PRETTY_FUNCTION__
	               << " Setting IPv6 socket dual stack" << std::endl;
#endif // PQISSL_DEBUG
#endif // IPV6_V6ONLY

	mTimeoutTS = time(NULL) + mConnectTimeout;
	//std::cerr << "Setting Connect Timeout " << mConnectTimeout << " Seconds into Future " << std::endl;

	sockaddr_storage_ipv4_to_ipv6(addr);
#ifdef PQISSL_DEBUG
	std::cerr << __PRETTY_FUNCTION__ << " Connecting To: "
	          << PeerId().toStdString() <<" via: "
	          << sockaddr_storage_tostring(addr) << std::endl;
#endif

	if (0 != (err = unix_connect(osock, addr)))
	{
		switch (errno)
		{
		case EINPROGRESS:
		case EWOULDBLOCK:
			waiting = WAITING_SOCK_CONNECT;
			sockfd = osock;
			return 0;
		default:
#ifdef PQISSL_DEBUG
			std::cerr << __PRETTY_FUNCTION__ << " Failure connect "
			          << sockaddr_storage_tostring(addr)
			          << " returns: "
			          << err << " -> errno: " << errno << " "
			          << socket_errorType(errno) << std::endl;
#endif

			net_internal_close(osock);
			osock = -1;
			waiting = WAITING_FAIL_INTERFACE;
			return -1;
		}
	}

	waiting = WAITING_SOCK_CONNECT;
	sockfd = osock;

#ifdef PQISSL_LOG_DEBUG 
	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::Initiate_Connection() Waiting for Socket Connect");
#endif

	return 1;
}


struct SocketState
{
	bool canRead = false;
	bool canWrite = false;
	bool exception = false;
};

/// Same meaning and errors (in errno on Unix) as select() for one socket.
/// @return false on error
static bool pollSocket(int fd, uint32_t usec, bool forRead, bool forWrite, SocketState& state)
{
#ifdef WINDOWS_SYS
	fd_set readFDs, writeFDs, exceptFDs;
	FD_ZERO(&readFDs);
	FD_ZERO(&writeFDs);
	FD_ZERO(&exceptFDs);

	if (forRead) FD_SET(fd, &readFDs);
	if (forWrite) FD_SET(fd, &writeFDs);
	FD_SET(fd, &exceptFDs);

	struct timeval timeout;
	timeout.tv_sec = 0;
	timeout.tv_usec = usec;

	if (select(fd + 1, &readFDs, &writeFDs, &exceptFDs, &timeout) < 0) return false;

	state.canRead = FD_ISSET(fd, &readFDs);
	state.canWrite = FD_ISSET(fd, &writeFDs);
	state.exception = FD_ISSET(fd, &exceptFDs);
#else
	// not select(): FD_SET() writes out of the fd_set when fd >= FD_SETSIZE
	struct pollfd pfd;
	pfd.fd = fd;
	pfd.events = POLLPRI | (forRead ? POLLIN : 0) | (forWrite ? POLLOUT : 0);
	pfd.revents = 0;

	if (poll(&pfd, 1, (usec + 999) / 1000) < 0) return false;
	if (pfd.revents & POLLNVAL)
	{
		errno = EBADF;
		return false;
	}

	// a closed or broken connection is reported by the next read or write
	const bool closed = pfd.revents & (POLLERR | POLLHUP);
	state.canRead = forRead && (closed || (pfd.revents & POLLIN));
	state.canWrite = forWrite && (closed || (pfd.revents & POLLOUT));
	state.exception = pfd.revents & POLLPRI;
#endif
	return true;
}

/******************************  CHECK SOCKET   *****************************
 * Check the Socket.
 *
 * pollSocket() and getsockopt().
 *
 * Specifics:
 * TCP / UDP
 * TCP - pollSocket()/getsockopt()
 * UDP - tou_error()
 *
 * X509 / XPGP - Same.
 *
 */

bool  	pqissl::CheckConnectionTimeout()
{
	/* new TimeOut code. */
	if (time(NULL) > mTimeoutTS)
	{
		std::string out;
		rs_sprintf(out, "pqissl::Basic_Connection_Complete() Connection Timed Out. Peer: %s Period: %lu", PeerId().toStdString().c_str(), mConnectTimeout);

#ifdef PQISSL_LOG_DEBUG2
		rslog(RSL_WARNING, pqisslzone, out);
#endif
		/* as sockfd is valid, this should close it all up */
		
#ifdef PQISSL_LOG_DEBUG2
		rslog(RSL_ALERT, pqisslzone, "pqissl::Basic_Connection_Complete() -> calling reset()");
#endif
		reset_locked();
		return true;
	}
	return false;
}



int 	pqissl::Basic_Connection_Complete()
{
#ifdef PQISSL_LOG_DEBUG 
	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::Basic_Connection_Complete()...");
#endif

	if (CheckConnectionTimeout())
	{
		// calls reset.
		return -1;
	}

	if (waiting != WAITING_SOCK_CONNECT)
	{
		rslog(RSL_ALERT, pqisslzone, 
	  		"pqissl::Basic_Connection_Complete() Wrong Mode");
		return -1;
	}

        if (sockfd == -1)
        {
                rslog(RSL_ALERT, pqisslzone,
                        "pqissl::Basic_Connection_Complete() problem with the socket descriptor. Aborting");
		rslog(RSL_ALERT, pqisslzone, "pqissl::Basic_Connection_Complete() -> calling reset()");
                reset_locked();
                return -1;
        }

#ifdef PQISSL_LOG_DEBUG 
  	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::Basic_Connection_Complete() Selecting ....");
#endif

	SocketState state;
	if (!pollSocket(sockfd, 0, true, true, state))
	{
		// select error.
  		rslog(RSL_WARNING, pqisslzone, 
	  	  "pqissl::Basic_Connection_Complete() Select ERROR(1)");
		
		net_internal_close(sockfd);
		sockfd=-1;
		//reset();
		waiting = WAITING_FAIL_INTERFACE;
		return -1;
	}

	if (state.exception)
	{
		// error - reset socket.
		// this is a definite bad socket!.
#ifdef PQISSL_LOG_DEBUG2
  		rslog(RSL_WARNING, pqisslzone, 
	  	  "pqissl::Basic_Connection_Complete() Select ERROR(2)");
#endif
		net_internal_close(sockfd);
		sockfd=-1;
		//reset();
		waiting = WAITING_FAIL_INTERFACE;
		return -1;
	}

	if (state.canWrite)
	{
#ifdef PQISSL_LOG_DEBUG 
  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  	  "pqissl::Basic_Connection_Complete() Can Write!");
#endif
	}
	else
	{
#ifdef PQISSL_LOG_DEBUG 
		// happens frequently so switched to debug msg.
  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  	  "pqissl::Basic_Connection_Complete() Not Yet Ready!");
#endif
		return 0;
	}

	if (state.canRead)
	{
#ifdef PQISSL_LOG_DEBUG 
  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  	  "pqissl::Basic_Connection_Complete() Can Read!");
#endif
	}
	else
	{
#ifdef PQISSL_LOG_DEBUG 
		// not ready return -1;
  		rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  	  "pqissl::Basic_Connection_Complete() Cannot Read!");
#endif
	}

	int err = 1;
	if (0==unix_getsockopt_error(sockfd, &err))
	{
		if (err == 0)
		{
			{
				std::string out;
				rs_sprintf(out, "pqissl::Basic_Connection_Complete() TCP Connection Complete: cert: %s on osock: ", PeerId().toStdString().c_str(), sockfd);
#ifdef PQISSL_LOG_DEBUG2
				rslog(RSL_WARNING, pqisslzone, out);
#endif
			}
			return 1;
		}
		else if (err == EINPROGRESS)
		{
			rslog(RSL_WARNING, pqisslzone, "pqissl::Basic_Connection_Complete() EINPROGRESS: cert: " + PeerId().toStdString());

			return 0;
		}
		else if ((err == ENETUNREACH) || (err == ETIMEDOUT))
		{
			rslog(RSL_WARNING, pqisslzone, "pqissl::Basic_Connection_Complete() ENETUNREACH/ETIMEDOUT: cert: " + PeerId().toStdString());

			// Then send unreachable message.
			net_internal_close(sockfd);
			sockfd=-1;
			//reset();
			
			waiting = WAITING_FAIL_INTERFACE;

			return -1;
		}
		else if ((err == EHOSTUNREACH) || (err == EHOSTDOWN))
		{
#ifdef PQISSL_DEBUG
			rslog(RSL_WARNING, pqisslzone, "pqissl::Basic_Connection_Complete() EHOSTUNREACH/EHOSTDOWN: cert: " + PeerId().toStdString());
#endif
			// Then send unreachable message.
			net_internal_close(sockfd);
			sockfd=-1;
			//reset();
			waiting = WAITING_FAIL_INTERFACE;

			return -1;
		}
		else if (err == ECONNREFUSED)
		{
#ifdef PQISSL_DEBUG
			rslog(RSL_WARNING, pqisslzone, "pqissl::Basic_Connection_Complete() ECONNREFUSED: cert: " + PeerId().toStdString());
#endif

			// Then send unreachable message.
			net_internal_close(sockfd);
			sockfd=-1;
			//reset();
			waiting = WAITING_FAIL_INTERFACE;

			return -1;
		}
		else if ((err == EACCES) || (err == EPERM))
		{
			/* EACCES: the remote side (typically an IPv6 home router
			 * firewall) answered with ICMPv6 "administratively prohibited"
			 * or "reject route". EPERM: a local firewall rule refused it.
			 * Either way this address is unreachable: try the next one. */
#ifdef PQISSL_DEBUG
			rslog(RSL_WARNING, pqisslzone, "pqissl::Basic_Connection_Complete() EACCES/EPERM: cert: " + PeerId().toStdString());
#endif
			net_internal_close(sockfd);
			sockfd=-1;
			waiting = WAITING_FAIL_INTERFACE;

			return -1;
		}

		RsWarn() << "pqissl: connection to " << PeerId() << " at "
		         << sockaddr_storage_tostring(remote_addr)
		         << " failed with unexpected socket error " << err
		         << " " << rs_errno_to_condition(err);

		/* Report the failure like the other errors do. Closing the socket
		 * without leaving WAITING_SOCK_CONNECT made the next tick call
		 * reset_locked() with nothing left to close, so no
		 * NET_CONNECT_FAILED was ever sent and p3LinkMgr kept the attempt
		 * pending: the peer's other addresses were never tried. */
		net_internal_close(sockfd);
		sockfd=-1;
		waiting = WAITING_FAIL_INTERFACE;
		return -1;
	}

  	rslog(RSL_ALERT, pqisslzone, 
	  "pqissl::Basic_Connection_Complete() BAD GETSOCKOPT!");
	waiting = WAITING_FAIL_INTERFACE;

	return -1;
}


int 	pqissl::Initiate_SSL_Connection()
{
	int err;

#ifdef PQISSL_LOG_DEBUG 
  	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::Initiate_SSL_Connection() Checking Basic Connection");
#endif

	if (0 >= (err = Basic_Connection_Complete()))
	{
		return err;
	}

#ifdef PQISSL_LOG_DEBUG 
  	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::Initiate_SSL_Connection() Basic Connection Okay");
#endif

	// setup timeout value.
	ssl_connect_timeout = time(NULL) + PQISSL_SSL_CONNECT_TIMEOUT;

	// Perform SSL magic.
	// library already inited by sslroot().
	SSL *ssl = SSL_new(AuthSSL::getAuthSSL()->getCTX());
	if (ssl == NULL)
	{
  		rslog(RSL_ALERT, pqisslzone, 
		  "pqissl::Initiate_SSL_Connection() SSL_new failed!");

		exit(1);
		return -1;
	}
	
#ifdef PQISSL_LOG_DEBUG 
  	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::Initiate_SSL_Connection() SSL Connection Okay");
#endif

    	if(ssl_connection != NULL)
	{
		SSL_shutdown(ssl_connection);
		SSL_free(ssl_connection) ;
	}
        
	ssl_connection = ssl;

	net_internal_SSL_set_fd(ssl, sockfd);
	if (err < 1)
	{
		std::string out = "pqissl::Initiate_SSL_Connection() SSL_set_fd failed!\n";
		printSSLError(ssl, err, SSL_get_error(ssl, err), ERR_get_error(), out);

		rslog(RSL_ALERT, pqisslzone, out);
	}

#ifdef PQISSL_LOG_DEBUG 
  	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::Initiate_SSL_Connection() Waiting for SSL Connection");
#endif

	waiting = WAITING_SSL_CONNECTION;
	return 1;
}

int pqissl::SSL_Connection_Complete()
{
#ifdef PQISSL_LOG_DEBUG 
  	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::SSL_Connection_Complete()??? ... Checking");
#endif

	if (waiting == WAITING_SSL_AUTHORISE)
	{
  		rslog(RSL_ALERT, pqisslzone, 
		  "pqissl::SSL_Connection_Complete() Waiting = W_SSL_AUTH");

		return 1;
	}
	if (waiting != WAITING_SSL_CONNECTION)
	{
  		rslog(RSL_ALERT, pqisslzone, 
		  "pqissl::SSL_Connection_Complete() Still Waiting..");

		return -1;
	}

#ifdef PQISSL_LOG_DEBUG 
  	rslog(RSL_DEBUG_BASIC, pqisslzone, 
	  "pqissl::SSL_Connection_Complete() Attempting SSL_connect");
#endif

	/* if we are passive - then accept! */
	int err;

	if (sslmode == PQISSL_ACTIVE)
	{
#ifdef PQISSL_LOG_DEBUG 
        rslog(RSL_DEBUG_BASIC, pqisslzone, "--------> Active Connect! Client side.");
#endif
        err = SSL_connect(ssl_connection);
	}
	else
	{
#ifdef PQISSL_LOG_DEBUG 
        rslog(RSL_DEBUG_BASIC, pqisslzone, "--------> Passive Accept! Server side.");
#endif
		err = SSL_accept(ssl_connection);
	}

	if (err != 1)
	{
		int serr = SSL_get_error(ssl_connection, err);
		if ((serr == SSL_ERROR_WANT_READ)  || (serr == SSL_ERROR_WANT_WRITE))
		{
#ifdef PQISSL_LOG_DEBUG 
  			rslog(RSL_DEBUG_BASIC, pqisslzone, 
			  "Waiting for SSL handshake!");
#endif

			waiting = WAITING_SSL_CONNECTION;
			return 0;
		}

		if(rsEvents)
		{
			X509 *x509 = SSL_get_peer_certificate(ssl_connection);

            if(x509)
			{
				auto ev = std::make_shared<RsAuthSslConnectionAutenticationEvent>();
				ev->mSslId = RsX509Cert::getCertSslId(*x509);
				ev->mErrorCode = RsAuthSslError::PEER_REFUSED_CONNECTION;

				if(!ev->mSslId.isNull())
					rsEvents->postEvent(ev);

				X509_free(x509); // SSL_get_peer_certificate() hands out a reference
			}
		}

		std::string out;
		rs_sprintf(out, "pqissl::SSL_Connection_Complete()\nIssues with SSL Connect(%d)!\n", err);
		printSSLError(ssl_connection, err, serr, ERR_get_error(), out);

		rslog(RSL_WARNING, pqisslzone, out);

		rslog(RSL_ALERT, pqisslzone, "pqissl::SSL_Connection_Complete() -> calling reset()");
		reset_locked();
		waiting = WAITING_FAIL_INTERFACE;

		return -1;
	}
	// if we get here... success v quickly.

	rslog(RSL_WARNING, pqisslzone, "pqissl::SSL_Connection_Complete() Success!: Peer: " + PeerId().toStdString());

	waiting = WAITING_SSL_AUTHORISE;
	return 1;
}

int pqissl::Authorise_SSL_Connection()
{
	Dbg3() << __PRETTY_FUNCTION__ << std::endl;

	constexpr int failure = -1;

	if (time(nullptr) > ssl_connect_timeout)
	{
		RsInfo() << __PRETTY_FUNCTION__ << " Connection timed out reset!"
		         << std::endl;
		reset_locked();
	}

	int err;
	if (0 >= (err = SSL_Connection_Complete())) return err;

	Dbg3() << __PRETTY_FUNCTION__ << "SSL_Connection_Complete success."
	       << std::endl;

	// reset switch.
	waiting = WAITING_NOT;

#ifdef RS_PQISSL_AUTH_DOUBLE_CHECK
	X509* peercert = SSL_get_peer_certificate(ssl_connection);
	if (!peercert)
	{
		RsFatal() << __PRETTY_FUNCTION__ << " failed to retrieve peer "
		          << "certificate at this point this should never happen!"
		          << std::endl;
		print_stacktrace();
		exit(failure);
	}

	RsPeerId certPeerId = RsX509Cert::getCertSslId(*peercert);
	if (RsPeerId(certPeerId) != PeerId())
	{
		RsErr() << __PRETTY_FUNCTION__ << " the cert Id doesn't match the peer "
		        << "id we're trying to connect to." << std::endl;

		/* TODO: Considering how difficult is managing to get a connection to a
		 * friend nowadays on the Internet because of evil NAT everywhere.
		 * If the cert is from a friend anyway we should find a way to make good
		 * use of this connection instead of throwing it away... */

		X509_free(peercert);
		reset_locked();
		return failure;
	}

	/* At this point the actual connection authentication has already been
	 * performed in AuthSSL::VerifyX509Callback, any furter authentication check
	 * like the followings are redundant. */

	bool isSslOnlyFriend = rsPeers->isSslOnlyFriend(certPeerId);

	uint32_t authErrCode = 0;
	if( !isSslOnlyFriend && !AuthSSL::instance().AuthX509WithGPG(peercert,false, authErrCode) )
	{
		// The PGP key of a short invite friend can arrive during the handshake
		RsErr() << __PRETTY_FUNCTION__ << " refusing the connection: wrong PGP "
		        << "signature on the certificate of " << certPeerId
		        << ", diagnostic: " << authErrCode << std::endl;

		X509_free(peercert);
		reset_locked();
		return failure;
	}

	RsPgpId pgpId = RsX509Cert::getCertIssuer(*peercert);
    if( !isSslOnlyFriend && pgpId != AuthPGP::getPgpOwnId() && !AuthPGP::isPGPAccepted(pgpId) )
	{
		// The user can remove the friend during the handshake
		RsErr() << __PRETTY_FUNCTION__ << " refusing the connection: " << pgpId
		        << " is not a friend any more." << std::endl;

		X509_free(peercert);
		reset_locked();
		return failure;
	}
#endif // def RS_PQISSL_AUTH_REDUNDANT_CHECK

	noteLinkUp_locked(false); // incoming damping bookkeeping

	Dbg2() << __PRETTY_FUNCTION__ << " Accepting connection to peer: "
	       << PeerId() << " with address: " << remote_addr << std::endl;

	X509_free(peercert); // SSL_get_peer_certificate() hands out a reference
	return accept_locked(ssl_connection, sockfd, remote_addr, false);
}


/********** Damping of freezing incoming links (see pqissl.h) ****************/

/* An incoming link that dies younger than this counts as young. A frozen link
 * is declared dead by pqiperson after ~100 s, a healthy one lives for hours. */
static const rstime_t PQISSL_YOUNG_LINK_AGE = 300;
/* A link that read nothing for this long before it died was frozen: a live
 * link reads a heartbeat every 5 s and pqiperson declares a link dead after
 * 60 s without packets. Young links the friend closed itself do not count. */
static const rstime_t PQISSL_FROZEN_SILENCE = 30;
/* Consecutive young frozen incoming links before damping: from then on one
 * incoming connection is admitted per window. The first window lasts
 * PQISSL_DAMPING_FIRST, each further frozen link doubles it up to
 * PQISSL_DAMPING_MAX, an incoming link that lives PQISSL_YOUNG_LINK_AGE ends
 * the damping. Our own dials to the friend are never damped. */
static const uint32_t PQISSL_YOUNG_DEATHS_FOR_DAMPING = 3;
static const rstime_t PQISSL_DAMPING_FIRST = 15*60;
static const rstime_t PQISSL_DAMPING_MAX = 30*60;
/* Damping leaves the friend to our own dials: a friend none of them reached
 * for this long is not damped, its incoming links are the only ones it has. */
static const rstime_t PQISSL_DIALED_LINK_MEMORY = 24*3600;

void pqissl::noteLinkUp_locked(bool incoming)
{
	if (active) noteLinkDown_locked(); // the new link replaces this one

	mLinkIncoming = incoming;
	mLinkSinceTS = time(nullptr);
	mLastReadTS = mLinkSinceTS;
	if (!incoming) mLastDialedLinkTS = mLinkSinceTS;
}

void pqissl::noteLinkDown_locked()
{
	if (!mLinkSinceTS) return;

	const rstime_t now = time(nullptr);
	const rstime_t age = now - mLinkSinceTS;
	mLinkSinceTS = 0;

	if (!mLinkIncoming)
	{
		mLastDialedLinkTS = now;
		return;
	}

	// Tor and I2P links run through the loopback: they tell nothing about the
	// friend's direct path.
	sockaddr_storage to = remote_addr;
	sockaddr_storage_ipv6_to_ipv4(to);
	if (sockaddr_storage_isLoopbackNet(to)) return;

	if (age >= PQISSL_YOUNG_LINK_AGE)
	{
		if (mDampingPeriod)
			RsInfo() << __PRETTY_FUNCTION__ << " " << PeerId() << ": an "
			         << "incoming link held " << age << " s, its incoming "
			         << "connections are no longer damped." << std::endl;
		mYoungIncomingDeaths = 0;
		mDampingPeriod = 0;
		mDampedUntilTS = 0;
		return;
	}

	// a young link that the friend closed itself tells nothing
	if (now - mLastReadTS < PQISSL_FROZEN_SILENCE) return;

	if (++mYoungIncomingDeaths < PQISSL_YOUNG_DEATHS_FOR_DAMPING) return;

	if (!mLastDialedLinkTS || now - mLastDialedLinkTS > PQISSL_DIALED_LINK_MEMORY)
	{
		if (mYoungIncomingDeaths == PQISSL_YOUNG_DEATHS_FOR_DAMPING)
			RsInfo() << __PRETTY_FUNCTION__ << " not damping incoming "
			         << "connections from " << PeerId() << ": its last "
			         << mYoungIncomingDeaths << " incoming links froze within "
			         << PQISSL_YOUNG_LINK_AGE << " s, but none of our own "
			         << "dials reached it in the last "
			         << PQISSL_DIALED_LINK_MEMORY/3600 << " h." << std::endl;
		return;
	}

	if (!mDampingPeriod) mDampingPeriod = PQISSL_DAMPING_FIRST;
	else if (2*mDampingPeriod < PQISSL_DAMPING_MAX) mDampingPeriod *= 2;
	else mDampingPeriod = PQISSL_DAMPING_MAX;
	mDampedUntilTS = now + mDampingPeriod;
	mDampedIncoming = 0;

	RsInfo() << __PRETTY_FUNCTION__ << " damping incoming connections from "
	         << PeerId() << " for " << mDampingPeriod/60 << " min: its last "
	         << mYoungIncomingDeaths << " incoming links froze within "
	         << PQISSL_YOUNG_LINK_AGE << " s. Our own dials go on."
	         << std::endl;
}

bool pqissl::admitIncoming(const sockaddr_storage &foreign_addr)
{
	RS_STACK_MUTEX(mSslMtx);

	sockaddr_storage from = foreign_addr;
	sockaddr_storage_ipv6_to_ipv4(from);

	// Tor and I2P connections all come from the loopback: never refused.
	if (!mDampingPeriod || sockaddr_storage_isLoopbackNet(from))
	{
		noteLinkUp_locked(true);
		return true;
	}

	/* An incoming connection always replaces our own link in accept_locked():
	 * the probe that ends a window must not replace one of ours that holds. */
	if (active && !mLinkIncoming)
	{
		RsInfo() << __PRETTY_FUNCTION__ << " refusing incoming connection from "
		         << PeerId() << " at " << sockaddr_storage_iptostring(from)
		         << ": its incoming links are damped and our own link to it "
		         << "is up" << std::endl;
		return false;
	}

	if (mDampedUntilTS)
	{
		// logged when the window starts and when it ends, not per refusal
		if (time(nullptr) < mDampedUntilTS)
		{
			++mDampedIncoming;
			return false;
		}

		RsInfo() << __PRETTY_FUNCTION__ << " admitting incoming connection from "
		         << PeerId() << " at " << sockaddr_storage_iptostring(from)
		         << " after " << mDampingPeriod/60 << " min of damping ("
		         << mDampedIncoming << " refused)" << std::endl;
		mDampedUntilTS = 0;
		mDampedIncoming = 0;
	}

	noteLinkUp_locked(true);
	return true;
}

/* This function is public, and callable from pqilistener - so must be mutex protected */
int pqissl::accept( SSL *ssl, int fd,
                    const sockaddr_storage &foreign_addr)
{
#ifdef PQISSL_DEBUG
	std::cerr << __PRETTY_FUNCTION__ << std::endl;
#endif

	RS_STACK_MUTEX(mSslMtx);
	return accept_locked(ssl, fd, foreign_addr, true);
}

bool pqissl::checkPeerCertificate_locked(SSL* ssl, bool& pending)
{
	pending = rsPeers->isSslOnlyFriend(PeerId());
	if(pending) return true;

	uint32_t diagnostic = 0;
	bool ok = false;
	std::string issuer;

	X509* peerCert = SSL_get_peer_certificate(ssl);
	if(peerCert)
	{
		issuer = RsX509Cert::getCertIssuerString(*peerCert);
		ok = AuthSSL::instance().AuthX509WithGPG(peerCert, false, diagnostic);
		X509_free(peerCert);
	}
	if(ok) return true;

	RsErr() << __PRETTY_FUNCTION__ << " closing the link with " << PeerId()
	        << ": its certificate is not signed by the PGP key of this friend, "
	        << "diagnostic: " << diagnostic << std::endl;

	if(rsEvents)
	{
		auto ev = std::make_shared<RsAuthSslConnectionAutenticationEvent>();
		ev->mSslId = PeerId();
		ev->mSslCn = issuer;
		ev->mPgpId = rsPeers->getGPGId(PeerId());
		ev->mLocator = RsUrl(remote_addr);
		ev->mErrorCode = RsAuthSslError::PGP_SIGNATURE_VALIDATION_FAILED;
		ev->mErrorMsg = "The certificate of this peer is not signed by the PGP key of the friend.";
		rsEvents->postEvent(ev);
	}
	return false;
}

int pqissl::accept_locked( SSL *ssl, int fd,
                           const sockaddr_storage &foreign_addr, bool incoming )
{
	Dbg3() << __PRETTY_FUNCTION__ << std::endl;

	constexpr int failure = -1;
	constexpr int success = 1;

#ifdef RS_PQISSL_BANLIST_DOUBLE_CHECK
	/* User-set bans are rejected before the SSL handshake, in
	 * pqissllistenbase::acceptconnection(). Automatically gathered bans
	 * (DHT-flagged masquerading IPs, auto-banned ranges) are instead decided
	 * here, once the peer has been authenticated: those lists routinely
	 * contain the shared exit addresses of CGNAT users (mobile/4G), and an
	 * IP-level reject would lock out legitimate friends whose certificate we
	 * have just verified. So at this point only refuse explicit user bans and
	 * unsatisfied whitelist requirements. */
	uint32_t check_result;
	uint32_t ban_reason = RSBANLIST_REASON_UNKNOWN;
	uint32_t checking_flags = RSBANLIST_CHECKING_FLAGS_BLACKLIST;

	if (rsPeers->servicePermissionFlags(PeerId()) & RS_NODE_PERM_REQUIRE_WL)
		checking_flags |= RSBANLIST_CHECKING_FLAGS_WHITELIST;

    {
        X509 *peer_cert = SSL_get_peer_certificate(ssl); // a reference of our own, released below
        if(peer_cert)
        {
            RsPeerId cert_id = RsX509Cert::getCertSslId(*peer_cert);
            if(cert_id != PeerId())
                std::cerr << "(EE) pqissl::accept_locked(): PeerId() is " << PeerId() << " but certificate ID is " << cert_id << std::endl;
            X509_free(peer_cert);
        }
    }

	if(rsBanList && !rsBanList->isAddressAccepted( foreign_addr, checking_flags, check_result, ban_reason ))
	{
		const char* connection = incoming
		        ? "incoming connection on our listening port"
		        : "connection we dialed over TCP or set up through the DHT over UDP";
		const char* reason_name =
		        (ban_reason == RSBANLIST_REASON_USER) ? "user" :
		        (ban_reason == RSBANLIST_REASON_DHT) ? "DHT" :
		        (ban_reason == RSBANLIST_REASON_AUTO_RANGE) ? "automatic range" :
		                                                      "unknown";

		if( check_result == RSBANLIST_CHECK_RESULT_NOT_WHITELISTED
		        || ban_reason == RSBANLIST_REASON_USER )
		{
			const bool not_whitelisted =
			        (check_result == RSBANLIST_CHECK_RESULT_NOT_WHITELISTED);

			// Report only what the check established: the address is either
			// outside the whitelist this friend requires, or matched by a
			// blacklist entry of reason "user". Such an entry is not
			// necessarily ours: friends share their ban lists with us.
			if(not_whitelisted)
				RsInfo() << __PRETTY_FUNCTION__ << " Refusing authenticated friend "
				         << PeerId() << " at " << foreign_addr << " (" << connection
				         << "): this friend requires white list clearance and the "
				         << "address is not in the IP whitelist." << std::endl;
			else
				RsInfo() << __PRETTY_FUNCTION__ << " Refusing authenticated friend "
				         << PeerId() << " at " << foreign_addr << " (" << connection
				         << "): the address is in the IP blacklist (entry of reason "
				         << reason_name << ")." << std::endl;

			if(rsEvents)
			{
				auto ev = std::make_shared<RsAuthSslConnectionAutenticationEvent>();
				X509 *x509 = SSL_get_peer_certificate(ssl);
				if(x509)
				{
					ev->mSslId = RsX509Cert::getCertSslId(*x509);
					ev->mPgpId = RsX509Cert::getCertIssuer(*x509);
					X509_free(x509); // SSL_get_peer_certificate() hands out a reference
				}
				else
					ev->mSslId = PeerId();
				// The dual-stack listener hands out IPv4-mapped IPv6
				// addresses: report the IPv4 form, the one the IP filter
				// checked and the one ban list entries are made of.
				sockaddr_storage reported_addr = foreign_addr;
				sockaddr_storage_ipv6_to_ipv4(reported_addr);
				ev->mLocator = RsUrl(reported_addr);
				ev->mErrorCode = not_whitelisted ? RsAuthSslError::IP_NOT_WHITELISTED
				                                 : RsAuthSslError::IP_IS_BLACKLISTED;
				rsEvents->postEvent(ev);
			}

			if(incoming)
			{
				// The listener hands the connection over and does not close
				// it when we fail: it is not ours yet, so close it here, or
				// the friend keeps an authenticated, silent link to us until
				// its heartbeat watchdog gives up. Our own state (a live link,
				// an outgoing attempt in progress) is another connection.
				SSL_shutdown(ssl);
				net_internal_close(fd);
				SSL_free(ssl);
			}
			else
				reset_locked(); // the connection we dialed is ssl_connection
			return failure;
		}

		RsInfo() << __PRETTY_FUNCTION__
		        << " Accepting authenticated friend " << PeerId() << " at "
		        << foreign_addr << " (" << connection << ") although the "
		        << "address is in the IP blacklist (entry of reason "
		        << reason_name << "): only entries of reason \"user\" refuse "
		        << "an authenticated friend." << std::endl;
	}
#endif //def RS_BANLIST_REDUNDANT_CHECK

	if (waiting != WAITING_NOT)
	{
		RsInfo() << __PRETTY_FUNCTION__ << " Peer: " << PeerId()
		         << " - Two connections in progress - Shut 1 down!"
		         << std::endl;

		// outgoing connection in progress.
		// shut this baby down.
		//
		// Thought I should shut down one in progress, and continue existing one!
		// But the existing one might be broke.... take second.
		// all we need is to never stop listening.
		
		switch(waiting)
		{
		case WAITING_SOCK_CONNECT:
#ifdef PQISSL_DEBUG
			std::cerr << __PRETTY_FUNCTION__ << " STATE = Waiting Sock Connect "
			          << "- close the socket" << std::endl;
#endif
			break;
		case WAITING_SSL_CONNECTION:
#ifdef PQISSL_DEBUG
			std::cerr << __PRETTY_FUNCTION__ << " STATE = Waiting SSL "
			          << "Connection - close sockfd + ssl_conn" << std::endl;
#endif
			break;
		case WAITING_SSL_AUTHORISE:
#ifdef PQISSL_DEBUG
			std::cerr << __PRETTY_FUNCTION__ << " STATE = Waiting SSL Authorise"
			          << " - close sockfd + ssl_conn" << std::endl;
#endif
			break;
		case WAITING_FAIL_INTERFACE:
#ifdef PQISSL_DEBUG
			std::cerr << __PRETTY_FUNCTION__ << " STATE = Failed, ignore?"
			          << std::endl;
#endif
			break;
		default:
			std::cerr << __PRETTY_FUNCTION__ << " STATE = Unknown - resetting!"
			          << std::endl;
			reset_locked();
			break;
		}
	}

	/* The friend may have changed since the handshake: checked again here, so
	 * that a link never becomes active with a certificate checked too early. */
	bool certCheckPending = false;
	if (!checkPeerCertificate_locked(ssl, certCheckPending))
	{
		if (ssl != ssl_connection)
		{
			// the connection in place, if any, stays
			SSL_shutdown(ssl);
			SSL_free(ssl);
			net_internal_close(fd);
		}
		else reset_locked();
		return failure;
	}

	/* shutdown existing - in all cases use the new one */
	if ((ssl_connection) && (ssl_connection != ssl))
	{
		RsInfo() << __PRETTY_FUNCTION__
		          << " closing Previous/Existing ssl_connection" << std::endl;
		SSL_shutdown(ssl_connection);
		SSL_free (ssl_connection);
	}

	if ((sockfd > -1) && (sockfd != fd))
	{
		RsInfo() << __PRETTY_FUNCTION__ << " closing Previous/Existing sockfd"
		          << std::endl;
		net_internal_close(sockfd);
	}


	// save ssl + sock.
	
	ssl_connection = ssl;
	sockfd = fd;
	mCertCheckPending = certCheckPending;
	mLinkMgr->setCertCheckPending(PeerId(), certCheckPending);

	// nothing read from the previous link goes on with this one
	total_len = 0;
	n_read_zero = 0;
	mNewLink = true;

	/* if we connected - then just writing the same over, 
	 * but if from ssllistener then we need to save the address.
	 */
	sockaddr_storage_copy(foreign_addr, remote_addr);

#if OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER)
	mActAsServer = (bool)ssl_connection->server;
#else
	mActAsServer = (bool)SSL_is_server(ssl_connection);
#endif

	RsInfo() << __PRETTY_FUNCTION__ << " SUCCESSFUL connection to: "
	          << PeerId().toStdString() << " remoteaddr: "
	          << sockaddr_storage_iptostring(remote_addr) << std::endl;

#ifdef PQISSL_DEBUG
	{
		int alg;
		std::cerr << __PRETTY_FUNCTION__ << "SSL Cipher: "
		          << SSL_get_cipher(ssl) << std::endl << "SSL Cipher Bits: "
		          << SSL_get_cipher_bits(ssl, &alg) << " - " << alg
		          << std::endl;
	}
#endif

	// make non-blocking / or check.....
	int err;
	if ((err = net_internal_fcntl_nonblock(sockfd)) < 0)
	{
		std::cerr << __PRETTY_FUNCTION__ << "Cannot make socket NON-Blocking "
		          << "reset!" << std::endl;

		active = false;
		waiting = WAITING_FAIL_INTERFACE; // failed completely.

		reset_locked();
		return failure;
	}
#ifdef PQISSL_DEBUG
	else std::cerr << __PRETTY_FUNCTION__ << " Socket made non-nlocking!"
	               << std::endl;
#endif

	// we want to continue listening - incase this socket is crap, and they try again.
	//stoplistening();

	// Debugging probe (off by default): kernel TCP state of this link. UDP links
	// (pqissludp) use tcponudp ids, not kernel sockets.
	if(dynamic_cast<pqissludp*>(this) == nullptr)
		PqiEchoProbe::instance().setSocket(PeerId(),fd) ;

	active = true;
	waiting = WAITING_NOT;
	mAcceptTS = time(NULL);
	mReceivedSinceAccept = false;

#ifdef PQISSL_DEBUG
	std::cerr << __PRETTY_FUNCTION__ << "connection complete - notifying parent"
	          << std::endl;
#endif

	// Notify the pqiperson.... (Both Connect/Receive)
	if (parent())
	{
		// Is the copy necessary?
		sockaddr_storage addr; sockaddr_storage_copy(remote_addr, addr);
		parent()->notifyEvent(this, NET_CONNECT_SUCCESS, addr);
	}
	return success;
}

/********** Implementation of BinInterface **************************
 * All the rest of the BinInterface.
 * This functions much be Mutex protected.
 *
 */

int 	pqissl::senddata(void *data, int len)
{
	RsStackMutex stack(mSslMtx); /**** LOCKED MUTEX ****/

	int tmppktlen ;

	// safety check.  Apparently this avoids some SIGSEGV.
	//
	if(ssl_connection == NULL)
		return -1;

#ifdef PQISSL_DEBUG
	std::cout << "Sending data thread=" << pthread_self() << ", ssl=" << (void*)this << ", size=" << len << std::endl ;
#endif
    	ERR_clear_error();
	tmppktlen = SSL_write(ssl_connection, data, len) ;

	if (len != tmppktlen)
	{
		std::string out = "pqissl::senddata() " + PeerId().toStdString();
		rs_sprintf_append(out, " Partial Send: len: %d sent: %d ", len, tmppktlen);
	
		int err = SSL_get_error(ssl_connection, tmppktlen);
		// incomplete operations - to repeat....
		// handled by the pqistreamer...
		if (err == SSL_ERROR_SYSCALL)
		{
			const int errsys = rs_last_socket_error();
			rs_sprintf_append(out, "SSL_write() SSL_ERROR_SYSCALL SOCKET_DEAD -> calling reset() errno: %d ", errsys);
			out += socket_errorType(errsys);
			std::cerr << out << std::endl;
			rslog(RSL_ALERT, pqisslzone, out);

			/* extra debugging - based on SSL_get_error() man page */
			{
				int sslerr = 0;
				std::string out2;
				rs_sprintf(out2, "SSL_ERROR_SYSCALL, ret == %d errno: %d %s\n", tmppktlen, errsys, socket_errorType(errsys).c_str());

				while(0 != (sslerr = ERR_get_error()))
				{
					rs_sprintf_append(out2, "SSLERR:%d:", sslerr);

					char sslbuf[256] = {0};
					out2 += ERR_error_string(sslerr, sslbuf);
					out2 += "\n";
				}
				rslog(RSL_ALERT, pqisslzone, out2);
			}

			notePeerClosed_locked(0);
			rslog(RSL_ALERT, pqisslzone, "pqissl::senddata() -> calling reset()");
			reset_locked();
			return -1;
		}
		else if (err == SSL_ERROR_ZERO_RETURN)
		{
			/* The peer sent a TLS close_notify: a clean disconnection that
			 * we noticed while writing, not an unhandled error. */
			RsInfo() << "pqissl: " << PeerId() << " at "
			         << sockaddr_storage_tostring(remote_addr)
			         << " closed the connection (TLS close_notify)";
			ERR_clear_error();
			reset_locked();
			return -1;
		}
		else if (err == SSL_ERROR_WANT_WRITE)
		{
			out += "SSL_write() SSL_ERROR_WANT_WRITE";
			rslog(RSL_WARNING, pqisslzone, out);
			return -1;
		}
		else if (err == SSL_ERROR_WANT_READ)
		{
			out += "SSL_write() SSL_ERROR_WANT_READ";
			rslog(RSL_WARNING, pqisslzone, out);
			//std::cerr << out << std::endl;
			return -1;
		}
		else
		{
			rs_sprintf_append(out, "SSL_write() unhandled SSL error %d\n", err);
			printSSLError(ssl_connection, tmppktlen, err, ERR_get_error(), out);
			out += "\n\tResetting!";
			std::cerr << out << std::endl;
			rslog(RSL_ALERT, pqisslzone, out);

			notePeerClosed_locked(0);
			rslog(RSL_ALERT, pqisslzone, "pqissl::senddata() -> calling reset()");
			reset_locked();
			return -1;
		}
	}
	return tmppktlen;
}

void pqissl::notePeerClosed_locked(unsigned long sslErr)
{
	/* Only a close that follows a completed handshake, before the peer sent
	 * a single byte, says something: the peer authenticated us and hung up on
	 * purpose. A later close is an ordinary link loss. */
	if(mAcceptTS == 0 || mReceivedSinceAccept) return;
	if(time(NULL) - mAcceptTS > PQISSL_EARLY_CLOSE_WINDOW) return;

	/* In TLS 1.3 our handshake completes before the peer has checked our
	 * certificate, so a rejection arrives as an alert on the first read
	 * instead of failing SSL_connect(): same meaning as the handshake-time
	 * PEER_REFUSED_CONNECTION. Alert reasons are SSL_AD_REASON_OFFSET + the
	 * alert number. */
	const int reason = ERR_GET_REASON(sslErr);
	const bool tlsAlert = sslErr != 0
	        && reason >= SSL_AD_REASON_OFFSET
	        && reason < SSL_AD_REASON_OFFSET + 256;
	const int alert = reason - SSL_AD_REASON_OFFSET;

	if(!tlsAlert)
	{
		++mEarlyCloseCount;
		if(mEarlyCloseCount < PQISSL_EARLY_CLOSE_THRESHOLD) return;
	}

	if(tlsAlert)
		RsWarn() << "Peer " << PeerId() << " at " << remote_addr
		         << " rejected us with a TLS alert right after the handshake: "
		         << SSL_alert_desc_string_long(alert) << " (" << alert << ")"
		         << std::endl;
	else
		RsWarn() << "Peer " << PeerId() << " at " << remote_addr
		         << " closed the connection right after authenticating us, "
		         << mEarlyCloseCount << " times in a row" << std::endl;

	if(!rsEvents) return;

	auto ev = std::make_shared<RsAuthSslConnectionAutenticationEvent>();
	ev->mSslId = PeerId();
	ev->mLocator = RsUrl(remote_addr);
	ev->mErrorCode = tlsAlert ? RsAuthSslError::PEER_REFUSED_CONNECTION
	                          : RsAuthSslError::PEER_CLOSED_AFTER_AUTH;
	rsEvents->postEvent(ev);
}

int pqissl::readdata(void *data, int len)
{
	RS_STACK_MUTEX(mSslMtx);

#ifdef PQISSL_DEBUG
	std::cout << "Reading data thread=" << pthread_self() << ", ssl="
	          << (void*)this << std::endl;
#endif

	// Safety check.  Apparently this avoids some SIGSEGV.
	if (ssl_connection == NULL) return -1;

	// The streamer may be in the middle of a packet of the previous link.
	if (mNewLink) return -1;

	// There is a do, because packets can be splitted into multiple ssl buffers
	// when they are larger than 16384 bytes. Such packets have to be read in 
	// multiple slices.
	do
	{
		int tmppktlen;

#ifdef PQISSL_DEBUG
		std::cerr << "calling SSL_read. len=" << len << ", total_len="
		          << total_len << std::endl;
#endif
		ERR_clear_error();

		tmppktlen = SSL_read(ssl_connection,
		                     (void*)( &(((uint8_t*)data)[total_len])),
		                     len-total_len);

#ifdef PQISSL_DEBUG
		std::cerr << "have read " << tmppktlen << " bytes" << std::endl ;
		std::cerr << "data[0] = " 
			<< (int)((uint8_t*)data)[total_len+0] << " "
			<< (int)((uint8_t*)data)[total_len+1] << " "
			<< (int)((uint8_t*)data)[total_len+2] << " "
			<< (int)((uint8_t*)data)[total_len+3] << " "
			<< (int)((uint8_t*)data)[total_len+4] << " "
			<< (int)((uint8_t*)data)[total_len+5] << " "
			<< (int)((uint8_t*)data)[total_len+6] << " "
			<< (int)((uint8_t*)data)[total_len+7] << std::endl ;
#endif

		// Need to catch errors.....
		if (tmppktlen <= 0) // probably needs a reset.
		{
			std::string out;

			int error = SSL_get_error(ssl_connection, tmppktlen);
			unsigned long err2 =  ERR_get_error();

			if ((error == SSL_ERROR_ZERO_RETURN) && (err2 == 0))
			{
				/* this code will be called when
				 * (1) moretoread -> returns true. +
				 * (2) SSL_read fails.
				 *
				 * There are two ways this can happen:
				 * (1) there is a little data on the socket, but not enough
				 * for a full SSL record, so there legimitately is no error, and the moretoread()
				 * was correct, but the read fails.
				 *
				 * (2) the socket has been closed correctly. this leads to moretoread() -> true, 
				 * and ZERO error.... we catch this case by counting how many times
				 * it occurs in a row (cos the other one will not).
				 */
				if (n_read_zero == 0)
				{
					/* first read_zero */
					mReadZeroTS = time(NULL);
				}

				++n_read_zero;
				out += "pqissl::readdata() " + PeerId().toStdString();
				rs_sprintf_append(out, " SSL_read() SSL_ERROR_ZERO_RETURN : nReadZero: %d", n_read_zero);

				/* Case (2) with the peer's TLS close_notify in hand: it closed
				 * the link on purpose and sends nothing more on it. Reset now,
				 * so that it counts as offline at once and what we send next
				 * waits for the next link instead of going into this one. The
				 * count is kept for a zero read without a close_notify. */
				const bool closeNotify =
				        SSL_get_shutdown(ssl_connection) & SSL_RECEIVED_SHUTDOWN;
				if (closeNotify)
					RsInfo() << "pqissl: " << PeerId() << " at "
					         << sockaddr_storage_tostring(remote_addr)
					         << " closed the connection (TLS close_notify)";

				if (closeNotify || ((PQISSL_MAX_READ_ZERO_COUNT < n_read_zero)
					&& (time(NULL) - mReadZeroTS > PQISSL_MAX_READ_ZERO_TIME)))
				{
					out += " Count passed Limit, shutting down!";
					rs_sprintf_append(out, " ReadZero Age: %ld", time(NULL) - mReadZeroTS);

					notePeerClosed_locked(0);
					rslog(RSL_ALERT, pqisslzone, "pqissl::readdata() -> calling reset()");
					reset_locked();
				}

#ifdef PQISSL_LOG_DEBUG2
				rslog(RSL_ALERT, pqisslzone, out);
#endif
				//std::cerr << out << std::endl ;
				return -1;
			}

			/* the only real error we expect */
			if (error == SSL_ERROR_SYSCALL)
			{
				out += "pqissl::readdata() " + PeerId().toStdString();
				out += " SSL_read() SSL_ERROR_SYSCALL";
				out += " SOCKET_DEAD -> calling reset()";
				const int syserr = rs_last_socket_error();
				rs_sprintf_append(out, " errno: %d", syserr);
				out += " " + socket_errorType(syserr);
				rslog(RSL_ALERT, pqisslzone, out);

				/* extra debugging - based on SSL_get_error() man page */
				{
					int sslerr = 0;
					std::string out2;
					rs_sprintf(out2, "SSL_ERROR_SYSCALL, ret == %d errno: %d %s\n", tmppktlen, syserr, socket_errorType(syserr).c_str());
	
					while(0 != (sslerr = ERR_get_error()))
					{
						rs_sprintf_append(out2, "SSLERR:%d : ", sslerr);
	
						char sslbuf[256] = {0};
						out2 += ERR_error_string(sslerr, sslbuf);
						out2 += "\n";
					}
					rslog(RSL_ALERT, pqisslzone, out2);
				}

				notePeerClosed_locked(0);
				rslog(RSL_ALERT, pqisslzone, "pqissl::readdata() -> calling reset()");
				reset_locked();
				std::cerr << out << std::endl ;
				return -1;
			}
			else if (error == SSL_ERROR_WANT_WRITE)
			{
				out += "SSL_read() SSL_ERROR_WANT_WRITE";
				rslog(RSL_WARNING, pqisslzone, out);
				std::cerr << out << std::endl ;
				return -1;
			}
			else if (error == SSL_ERROR_WANT_READ)				
			{							
				// SSL_WANT_READ is not a crittical error. It's just a sign that
				// the internal SSL buffer is not ready to accept more data. So -1 
				// is returned, and the connection will be retried as is on next
				// call of readdata().

#ifdef PQISSL_DEBUG
				out += "SSL_read() SSL_ERROR_WANT_READ";
				rslog(RSL_DEBUG_BASIC, pqisslzone, out);
#endif
				return -1;
			}
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
			else if ( error == SSL_ERROR_SSL &&
			          ERR_GET_REASON(err2) == SSL_R_UNEXPECTED_EOF_WHILE_READING )
			{
				/* OpenSSL 3 reports a peer that closed the TCP connection
				 * without a TLS close_notify (crash, kill, NAT timeout...) as
				 * SSL_ERROR_SSL. That is an ordinary disconnection, not an
				 * unknown error: one line is enough. */
				RsInfo() << "pqissl: " << PeerId() << " at "
				         << sockaddr_storage_tostring(remote_addr)
				         << " closed the connection without TLS close_notify";
				ERR_clear_error();
				reset_locked();
				return -1;
			}
#endif
			else
			{
				rs_sprintf_append(out, "SSL_read() unhandled SSL error %d, resetting", error);
				rslog(RSL_ALERT, pqisslzone, out);
				std::cerr << out << std::endl ;
				std::cerr << ", SSL_read() output is " << tmppktlen << std::endl ;

			printSSLError(ssl_connection, tmppktlen, error, err2, out);
            
				notePeerClosed_locked(err2);
				rslog(RSL_ALERT, pqisslzone, "pqissl::readdata() -> calling reset()");
				reset_locked();
				return -1;
			}

			rslog(RSL_ALERT, pqisslzone, out);
			//exit(1);
		}
		else
		{
			total_len+=tmppktlen ;

			if(!mReceivedSinceAccept)
			{
				mReceivedSinceAccept = true;
				mEarlyCloseCount = 0;
			}
		}
	} while(total_len < len) ;

#ifdef PQISSL_DEBUG
	std::cerr << "pqissl: have read data of length " << total_len << ", expected is " << len << std::endl ;
#endif

	if (len != total_len)
	{
		std::string out;
		rs_sprintf(out, "pqissl::readdata() Full Packet Not read!\n -> Expected len(%d) actually read(%d)", len, total_len);
		std::cerr << out << std::endl;
		rslog(RSL_WARNING, pqisslzone, out);
	}
	total_len = 0 ;		// reset the packet pointer as we have finished a packet.
	n_read_zero = 0;
	mLastReadTS = time(nullptr); // incoming damping
	return len;//tmppktlen;
}


bool pqissl::takeNewLink()
{
	RS_STACK_MUTEX(mSslMtx);

	const bool res = mNewLink;
	mNewLink = false;
	return res;
}

// dummy function currently.
int 	pqissl::netstatus()
{
	return 1;
}

int 	pqissl::isactive()
{
    return active;	// no need to mutex this. It's atomic.
}

bool 	pqissl::moretoread(uint32_t usec)
{
	RsStackMutex stack(mSslMtx); /**** LOCKED MUTEX ****/

#ifdef PQISSL_DEBUG
	{
		std::string out;
		rs_sprintf(out, "pqissl::moretoread() polling socket (%d)", sockfd);
		rslog(RSL_DEBUG_ALL, pqisslzone, out);
	}
#endif

	if(sockfd == -1)
	{
	   std::cerr << "pqissl::moretoread(): socket is invalid or closed." << std::endl;
	   return 0 ;
	}

	SocketState state;
	if (!pollSocket(sockfd, usec, true, false, state))
	{
		rslog(RSL_ALERT, pqisslzone, 
			"pqissl::moretoread() Select ERROR!");
		RS_WARN(strerror(errno));

		if (errno == EBADF) {
			// happens when SAM is shut down
			rslog(RSL_ALERT, pqisslzone, "pqissl::moretoread() -> calling reset()");
			reset_locked();
		}
		return 0;
	}

	if (state.exception)
	{
		// error - reset socket.
		rslog(RSL_ALERT, pqisslzone, 
			"pqissl::moretoread() Select Exception ERROR!");

		// this is a definite bad socket!.
		// reset.
		rslog(RSL_ALERT, pqisslzone, "pqissl::moretoread() -> calling reset()");
		reset_locked();
		return 0;
	}


	if (state.canRead)
	{
#ifdef PQISSL_LOG_DEBUG 
		rslog(RSL_DEBUG_BASIC, pqisslzone, 
			"pqissl::moretoread() Data to Read!");
#endif
		return 1;
	}
	else if(SSL_pending(ssl_connection) > 0)
    {
        return 1 ;
    }
    else
	{
#ifdef PQISSL_DEBUG 
		rslog(RSL_DEBUG_ALL, pqisslzone, 
			"pqissl::moretoread() No Data to Read!");
#endif
		return 0;
	}

}

bool 	pqissl::cansend(uint32_t usec)
{
	RsStackMutex stack(mSslMtx); /**** LOCKED MUTEX ****/

#ifdef PQISSL_DEBUG
	rslog(RSL_DEBUG_ALL, pqisslzone, 
		"pqissl::cansend() polling socket!");
#endif

	if(sockfd == -1)
	{
	   std::cerr << "pqissl::cansend(): socket is invalid or closed." << std::endl;
	   return 0 ;
	}

	SocketState state;
	if (!pollSocket(sockfd, usec, false, true, state))
	{
		// select error.
		rslog(RSL_ALERT, pqisslzone, 
			"pqissl::cansend() Select Error!");

		return 0;
	}

	if (state.exception)
	{
		// error - reset socket.
		rslog(RSL_ALERT, pqisslzone, 
			"pqissl::cansend() Select Exception!");

		// this is a definite bad socket!.
		// reset.
		rslog(RSL_ALERT, pqisslzone, "pqissl::cansend() -> calling reset()");
		reset_locked();
		return 0;
	}

	if (state.canWrite)
	{
#ifdef PQISSL_DEBUG 
		// write can work.
		rslog(RSL_DEBUG_ALL, pqisslzone, 
			"pqissl::cansend() Can Write!");
#endif
		return 1;
	}
	else
	{
#ifdef PQISSL_DEBUG 
		// write can work.
		rslog(RSL_DEBUG_BASIC, pqisslzone, 
			"pqissl::cansend() Can *NOT* Write!");
#endif

		return 0;
	}

}

RsFileHash pqissl::gethash() { return RsFileHash(); }

/********** End of Implementation of BinInterface ******************/


int pqissl::net_internal_close(int fd)
{
	return unix_close(fd);
}

int pqissl::net_internal_SSL_set_fd(SSL *ssl, int fd)
{
	return SSL_set_fd(ssl, fd);
}

int pqissl::net_internal_fcntl_nonblock(int fd)
{
	return unix_fcntl_nonblock(fd);
}
