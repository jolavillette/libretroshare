/*******************************************************************************
 * libretroshare/src/pqi: pqissl.h                                             *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright (C) 2004-2006  Robert Fernie <retroshare@lunamutt.com>            *
 * Copyright (C) 2015-2019  Gioacchino Mazzurco <gio@retroshare.cc>             *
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
#pragma once

// operating system specific network header.
#include "pqi/pqinetwork.h"

#include <atomic>
#include <string>
#include <map>

#include "pqi/pqi_base.h"
#include "pqi/authssl.h"

#define RS_PQISSL_AUTH_DOUBLE_CHECK 1

#define RS_PQISSL_BANLIST_DOUBLE_CHECK 1


#define WAITING_NOT            0
#define WAITING_DELAY	       1
#define WAITING_SOCK_CONNECT   2
#define WAITING_SSL_CONNECTION 3
#define WAITING_SSL_AUTHORISE  4
#define WAITING_FAIL_INTERFACE 5

#define PQISSL_PASSIVE  0x00
#define PQISSL_ACTIVE   0x01

const int PQISSL_LOCAL_FLAG = 0x01;
const int PQISSL_REMOTE_FLAG = 0x02;
const int PQISSL_DNS_FLAG = 0x04;

/* not sure about the value? */
const int PQISSL_UDP_FLAG = 0x02;

/* TCP buffer size for Windows systems */
const int WINDOWS_TCP_BUFFER_SIZE = 512 * 1024; // 512 KB


//	This is a (very) simple overview of the different state machnines. The tree includes high level funtions only.
//
//	connect_parameter() is used to pass down settings, like address or timeout values
//
//	tick() or connect()
//     |
//     +----- ConnectAttempt()
//                 |
//                 +--WAITING_NOT or WAITING_DELAY
//                 |           |
//                 |           +----- Delay_Connection()
//                 |                       |
//                 |                       +--WAITING_NOT
//                 |                       |        - set 'waiting' to WAITING_DELAY and set delay for next connection attempt
//                 |                       |
//                 |                       +--WAITING_DELAY
//                 |                                   |
//                 |                                   +----- Initiate_Connection()
//                 |                                               |
//                 |                                               +----- setup socket
//                 |                                               +----- connect
//                 |                                                        - on success: set "waiting" to WAITING_SOCK_CONNECT and "sockfd" to newly created socket
//                 |                                                        - on failure: set "waiting" to WAITING_FAIL_INTERFACE
//                 |
//                 +--WAITING_SOCK_CONNECT
//                 |           |
//                 |           +----- Initiate_SSL_Connection()
//                 |                       |
//                 |                       +----- Basic_Connection_Complete()
//                 |                       |           |
//                 |                       |           +----- CheckConnectionTimeout()
//                 |                       |           |
//                 |                       |           +----- ready up socket.
//                 |                       |                    - SOCKS, udp tou, i2p BOB intercept here
//                 |                       |                    - on failure: set "waiting" to WAITING_FAIL_INTERFACE and "sockfd" to -1
//                 |                       |
//                 |                       +----- create SSL context and attach file descriptors
//                 |                              - on success:_set "waiting" to WAITING_SSL_CONNECTION
//                 |
//                 +--WAITING_SSL_CONNECTION or WAITING_SSL_AUTHORISE
//                 |           |
//                 |           +----- Authorise_SSL_Connection()
//                 |                       |
//                 |                       +----- SSL_Connection_Complete()
//                 |                       |           |
//                 |                       |           +----- performes TSL handshake
//                 |                       |                    - on success: set "waiting" to WAITING_SSL_AUTHORISE
//                 |                       |                    - on failure: set "waiting" to WAITING_FAIL_INTERFACE
//                 |                       |
//                 |                       +----- set "waiting" to WAITING_NOT
//                 |                       |
//                 |                       +----- accept_locked()
//                 |                                - add peer to the rest of RS and start pqi thread
//                 |
//                 |
//                 +--WAITING_FAIL_INTERFACE
//	                 	       |
//                             +----- Failed_Connection()
//                                      - set "waiting" to WAITING_NOT
//


/***************************** pqi Net SSL Interface *********************************
 * This provides the base SSL interface class, 
 * and handles most of the required functionality.
 *
 * there are a series of small fn's that can be overloaded
 * to provide alternative behaviour....
 *
 * Classes expected to inherit from this are:
 *
 * pqissllistener 	-> pqissllistener  (tcp only)
 * 			-> pqixpgplistener (tcp only)	
 *
 * pqissl	 	-> pqissltcp
 * 			-> pqissludp
 * 			-> pqixpgptcp
 * 			-> pqixpgpudp
 *
 */

class pqissllistener;
class p3LinkMgr;
struct RsPeerCryptoParams;

class pqissl: public NetBinInterface
{
public:
	pqissl(pqissllistener *l, PQInterface *parent, 
                p3LinkMgr *lm);
virtual ~pqissl();

	// NetInterface
virtual int connect(const struct sockaddr_storage &raddr);
virtual int listen();
virtual int stoplistening();
virtual int reset();
virtual int disconnect();
virtual int getConnectAddress(struct sockaddr_storage &raddr);

virtual bool connect_parameter(uint32_t /*type*/, const std::string & /*value*/) { return false; }
virtual bool connect_parameter(uint32_t type, uint32_t value);

	// BinInterface
virtual int	tick();
virtual int     status();

virtual int senddata(void*, int);
virtual int readdata(void*, int);
virtual bool takeNewLink();
virtual int netstatus();
virtual int isactive();
virtual bool moretoread(uint32_t usec);
virtual bool cansend(uint32_t usec);

virtual int close(); /* BinInterface version of reset() */
virtual RsFileHash gethash(); /* not used here */
virtual bool bandwidthLimited() { return true ; }

/// The friend dialed us while the link we dialed to it is fresh: the
/// listener closes the incoming connection (see pqiperson).
bool keepsOwnDialedLink();

public:

/// initiate incoming connection.
int accept(SSL *ssl, int fd, const struct sockaddr_storage &foreign_addr);

/// Called by the listener before accept(). Returns false when the incoming
/// connection must be closed because this friend's incoming links are being
/// damped (see "Damping of freezing incoming links" below).
bool admitIncoming(const struct sockaddr_storage &foreign_addr);

void getCryptoParams(RsPeerCryptoParams& params) ;
bool actAsServer();


protected:


	/* no mutex protection for these ones */

	p3LinkMgr *mLinkMgr;
	pqissllistener *pqil; 

	RsMutex mSslMtx; /**** MUTEX protects data and fn below ****/

	bool mNewLink = false; /// the streamer has not seen this link yet, see takeNewLink()

virtual int reset_locked();

	/// Finish setting up an authenticated connection. @p incoming is true for
	/// a connection accepted on our listening port, false for one we dialed
	/// over TCP or set up through the DHT over UDP.
	int accept_locked( SSL *ssl, int fd,
	                   const sockaddr_storage& foreign_addr, bool incoming );

	/// Check the PGP signature of the certificate the peer presented. For a
	/// friend added by short invite whose PGP key we don't have yet, the check
	/// stays pending: tick() does it when the key is there.
	/// @return false if the link must be closed
	bool checkPeerCertificate_locked(SSL* ssl, bool& pending);

	// A little bit of information to describe 
	// the SSL state, this is needed
	// to allow full Non-Blocking Connect behaviour.
	// This fn loops through the following fns.
	// to complete an SSL.

int 	ConnectAttempt();

virtual int Failed_Connection();

	// Start up connection with delay...
virtual int Delay_Connection();

	// These two fns are overloaded for udp/etc connections.
virtual int Initiate_Connection();
virtual int Basic_Connection_Complete();

	// These should be identical for all cases,
	// differences are achieved via the net_internal_* fns.
int Initiate_SSL_Connection();
int SSL_Connection_Complete();
int Authorise_SSL_Connection();

	// check connection timeout.
bool  	CheckConnectionTimeout();


	/* Do we really need this ?
	 * It is very specific TCP+SSL stuff and unlikely to be reused.
	 * In fact we are overloading them in pqissludp case where they do different things or nothing.
	 */
	virtual int net_internal_close(int fd);
	virtual int net_internal_SSL_set_fd(SSL *ssl, int fd);
	virtual int net_internal_fcntl_nonblock(int fd);


	/* data */
	std::atomic<bool> active;	// read without the lock by isactive()
	bool certvalid;
	bool mCertCheckPending; // for ssl_connection, see checkPeerCertificate_locked()

	int waiting; 

	// addition for udp (tcp version == ACTIVE).
	int sslmode;     

	SSL *ssl_connection;
	int sockfd;
	std::atomic<bool> mActAsServer{false}; // of the last link that came up

	struct sockaddr_storage remote_addr;

	void *readpkt;
	int pktlen;
	int total_len ; // saves the reading state accross successive calls.

	int attempt_ts;

	int n_read_zero; /* a counter to determine if the connection is really dead */
	rstime_t mReadZeroTS; /* timestamp of first READ_ZERO occurance */

	/* Detection of a peer that authenticates us and then hangs up before
	 * sending anything (ban list / whitelist refusal on its side). The
	 * counter deliberately survives reset_locked(): it counts consecutive
	 * connections, and is cleared by the first byte the peer sends. */
	rstime_t mAcceptTS;         /* handshake completion, 0 outside the window */
	bool mReceivedSinceAccept;  /* any byte read since mAcceptTS */
	uint32_t mEarlyCloseCount;  /* consecutive early closes */

	/* Called on every peer-initiated close path, before reset_locked().
	 * sslErr is the ERR_get_error() value when the close was a TLS alert. */
	void notePeerClosed_locked(unsigned long sslErr);

	int ssl_connect_timeout; /* timeout to ensure that we don't get stuck (can happen on udp!) */

	uint32_t mConnectDelay;
	rstime_t   mConnectTS;
	uint32_t mConnectTimeout;
	rstime_t   mTimeoutTS;

	/* Damping of freezing incoming links. With some friends the links they
	 * open to us freeze within seconds while the links we open to them hold
	 * for hours (Russian ISPs freeze the TCP flows their customers open to
	 * foreign hosting addresses). Once a friend's incoming links keep
	 * freezing, admitIncoming() admits one of its incoming connections per
	 * damping window (15 then 30 min) instead of one every ~140 s, and none
	 * while one of our own links to it is up. Our own dials are never damped.
	 * Only a friend that one of our dials reached in the last 24 h is damped:
	 * a friend our dials do not reach (a phone or a node behind NAT) has no
	 * other links than its incoming ones. Memory only, reset by a restart. */
	bool mLinkIncoming = false;         ///< direction of the current link
	rstime_t mLinkSinceTS = 0;          ///< when the current link came up, 0 if none
	rstime_t mLastReadTS = 0;           ///< last packet read on the current link
	uint32_t mYoungIncomingDeaths = 0;  ///< consecutive incoming links that froze young
	rstime_t mDampingPeriod = 0;        ///< current damping window, 0 if not damped
	rstime_t mDampedUntilTS = 0;        ///< incoming refused until then
	uint32_t mDampedIncoming = 0;       ///< refused in the current window
	rstime_t mLastDialedLinkTS = 0;     ///< last time one of our own links to it was up, 0 if never

	void noteLinkUp_locked(bool incoming);
	void noteLinkDown_locked();

	RS_SET_CONTEXT_DEBUG_LEVEL(1)

private:
	// ssl only fns.
	int connectInterface(const struct sockaddr_storage &addr);
};
