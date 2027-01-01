/*******************************************************************************
 * libretroshare/src/upnp: upnphandler_miniupnp.cc                             *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2007-2018 Retroshare Team <contact@retroshare.cc>          *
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
// Windows / Mac version.
/* This stuff is actually C */

#ifdef  __cplusplus
extern "C" {
#endif

#ifdef  __cplusplus
} /* extern C */
#endif
/* This stuff is actually C */

#include "rs_upnp/upnphandler_miniupnp.h"
#include "rs_upnp/upnputil.h"

class uPnPConfigData
{
	public:
		struct UPNPDev * devlist;
		struct UPNPUrls urls;
		struct IGDdatas data;
		char lanaddr[16];	/* my ip address on the LAN */
#if MINIUPNPC_API_VERSION >= 18
		char wanaddr[16];	/* my ip address on the WAN */
#endif
};

#include <cstdlib>
#include <iostream>
#include <string>

#ifndef WINDOWS_SYS
#include <poll.h>
#endif

#include "pqi/pqinetwork.h"
#include "util/rsnet.h"

/* Whether the router behind controlURL ("http://192.168.1.1:5000/ctl")
 * accepts a TCP connection within timeoutMs. A router that does not answer
 * (it hung, or the phone left its network) makes each UPnP command wait for
 * miniupnpc's own timeouts, several seconds. Only an IPv4 literal is checked:
 * for any other host this returns true. */
static bool igdAnswers(const char *controlURL, int timeoutMs)
{
	if (!controlURL) return true;

	std::string hostPort(controlURL);
	const std::string::size_type scheme = hostPort.find("://");
	if (scheme != std::string::npos) hostPort.erase(0, scheme + 3);
	hostPort = hostPort.substr(0, hostPort.find('/'));

	std::string host = hostPort;
	uint16_t port = 80;
	const std::string::size_type colon = hostPort.find(':');
	if (colon != std::string::npos)
	{
		host = hostPort.substr(0, colon);
		port = static_cast<uint16_t>(atoi(hostPort.c_str() + colon + 1));
	}

	sockaddr_storage addr;
	sockaddr_storage_clear(addr);
	if (!sockaddr_storage_ipv4_aton(addr, host.c_str()) || !port) return true;
	sockaddr_storage_ipv4_setport(addr, port);

	const int fd = unix_socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return true;
	unix_fcntl_nonblock(fd);
	if (connect(fd, reinterpret_cast<const sockaddr *>(&addr),
	            sizeof(sockaddr_in)) != 0)
	{
		const int err = rs_socket_error();
		if (err != EINPROGRESS && err != EWOULDBLOCK)
		{
			unix_close(fd); /* no route to it, for instance */
			return false;
		}
	}
	/* The result shows below and in SO_ERROR. */

#ifdef WINDOWS_SYS
	fd_set writeSet, errorSet;
	FD_ZERO(&writeSet);
	FD_ZERO(&errorSet);
	FD_SET(fd, &writeSet);
	FD_SET(fd, &errorSet); /* Windows reports a failed connect here */
	timeval timeout;
	timeout.tv_sec = timeoutMs / 1000;
	timeout.tv_usec = (timeoutMs % 1000) * 1000;

	const bool ready = select(fd + 1, nullptr, &writeSet, &errorSet, &timeout) > 0;
#else
	/* not select(): FD_SET() writes out of the fd_set when fd >= FD_SETSIZE */
	struct pollfd pfd;
	pfd.fd = fd;
	pfd.events = POLLOUT;
	pfd.revents = 0;
	const bool ready = poll(&pfd, 1, timeoutMs) > 0;
#endif

	bool answered = false;
	if (ready)
	{
		int err = 1;
		answered = unix_getsockopt_error(fd, &err) == 0 && err == 0;
	}
	unix_close(fd);
	return answered;
}

/* Whether the value returned by UPNP_GetValidIGD() stands for a router. The
 * function also returns the first UPnP device it finds (a TV, a media player)
 * when none is a router. */
static bool isRouter(int igdStatus)
{
#if MINIUPNPC_API_VERSION >= 18
	const int notRouter = 4; /* UPNP_UNKNOWN_DEVICE */
#else
	const int notRouter = 3;
#endif
	return igdStatus > 0 && igdStatus < notRouter;
}

bool upnphandler::initUPnPState()
{
	/* allocate memory */
	uPnPConfigData *upcd = new uPnPConfigData;
#if MINIUPNPC_API_VERSION >= 14 //1.9 2015/07/23
	/* $Id: miniupnpc.h,v 1.44 2015/07/23 20:40:10 nanard Exp $ */
	//upnpDiscover(int delay, const char * multicastif,
	//             const char * minissdpdsock, int sameport,
	//             int ipv6, unsigned char ttl,
	//             int * error);
	unsigned char ttl = 2;	/* defaulting to 2 */
	upcd->devlist = upnpDiscover(2000, NULL,
	                             NULL, 0,
	                             0, ttl,
	                             NULL);
#else
#if MINIUPNPC_API_VERSION >= 8 //1.5 2011/04/18
	/* $Id: miniupnpc.h,v 1.41 2015/05/22 10:23:48 nanard Exp $ */
	/* $Id: miniupnpc.h,v 1.23 2011/04/11 08:21:46 nanard Exp $ */
	//upnpDiscover(int delay, const char * multicastif,
	//             const char * minissdpdsock, int sameport,
	//             int ipv6,
	//             int * error);
	upcd->devlist = upnpDiscover(2000, NULL,
	                             NULL, 0,
	                             0,
	                             NULL);
#else
#if MINIUPNPC_API_VERSION >= 6//1.5 2011/03/14
	/* $Id: miniupnpc.h,v 1.21 2011/03/14 13:37:12 nanard Exp $ */
	//upnpDiscover(int delay, const char * multicastif,
	//             const char * minissdpdsock, int sameport,
	//             int * error);
	upcd->devlist = upnpDiscover(2000, NULL,
	                             NULL, 0,
	                             NULL);
#else
#if MINIUPNPC_API_VERSION >= -4//1.1 2008/09/25
	/* $Id: miniupnpc.h,v 1.20 2011/02/07 16:46:05 nanard Exp $ */
	/* $Id: miniupnpc.h,v 1.18 2008/09/25 18:02:50 nanard Exp $ */
	//upnpDiscover(int delay, const char * multicastif,
	//             const char * minissdpdsock, int sameport);
	upcd->devlist = upnpDiscover(2000, NULL,
	                             NULL, 0);
#else
#if MINIUPNPC_API_VERSION >= -5//1.0 2007/12/19
	/* $Id: miniupnpc.h,v 1.17 2007/12/19 14:58:54 nanard Exp $ */
	//upnpDiscover(int delay, const char * multicastif,
	//             const char * minissdpdsock);
	upcd->devlist = upnpDiscover(2000, NULL,
	                             NULL);
#else
#if MINIUPNPC_API_VERSION >= -6//1.0 2007/10/16
	/* $Id: miniupnpc.h,v 1.15 2007/10/16 15:07:32 nanard Exp $ */
	//LIBSPEC struct UPNPDev * upnpDiscover(int delay, const char * multicastif);
	upcd->devlist = upnpDiscover(2000, NULL);
#else
#if MINIUPNPC_API_VERSION >= -7//1.0 2006/09/04
	/* $Id: miniupnpc.h,v 1.14 2007/10/01 13:42:52 nanard Exp $ */
	/* $Id: miniupnpc.h,v 1.9 2006/09/04 09:30:17 nanard Exp $ */
	//struct UPNPDev * upnpDiscover(int);
	upcd->devlist = upnpDiscover(2000);
#else
#error MINIUPNPC_API_VERSION is not defined. You may define one follow miniupnpc library version
	//2006/09/04 to 2007/10/01 => -7//Start return struct UPNPDev * for upnpDiscover
	//2007/10/16 => -6 upnpDiscover
	//2007/12/19 => -5 upnpDiscover
	//2008/09/25 => -4 upnpDiscover
	//2009/04/17 => -3 UPNP_AddPortMapping
	//2010/12/09 => -2 //struct IGDdatas_service CIF;
	//2011/02/15 => -1 UPNP_AddPortMapping
	//2011/03/14 => 6 //Start of MINIUPNPC_API_VERSION
#endif//>=-7
#endif//>=-6
#endif//>=-5
#endif//>=-4
#endif//>=6
#endif//>=8
#endif//>=14

	if(upcd->devlist)
	{
		struct UPNPDev * device;
		printf("List of UPNP devices found on the network :\n");
		for(device=upcd->devlist;device;device=device->pNext)
		{
			printf("\n desc: %s\n st: %s\n",
				   device->descURL, device->st);
		}
		putchar('\n');
		const int igdStatus = UPNP_GetValidIGD(upcd->devlist, &(upcd->urls),
				&(upcd->data), upcd->lanaddr,
				sizeof(upcd->lanaddr)
#if MINIUPNPC_API_VERSION >= 18
				, upcd->wanaddr, sizeof(upcd->wanaddr)
#endif
				);
		if(isRouter(igdStatus))
		{
			printf("Found valid IGD : %s\n",
					upcd->urls.controlURL);
			printf("Local LAN ip address : %s\n",
					upcd->lanaddr);

			/* MODIFY STATE */
			dataMtx.lock(); /* LOCK MUTEX */

			/* convert to ipaddress. */
			inet_aton(upcd->lanaddr, &(upnp_iaddr.sin_addr));
			upnp_iaddr.sin_port = htons(iport);

			upnpState = RS_UPNP_S_READY;
			if (upnpConfig)
			{
				delete upnpConfig;
			}
			upnpConfig = upcd;   /* */

			dataMtx.unlock(); /* UNLOCK MUTEX */


			/* done -> READY */
			return 1;

		}
		else
		{
			fprintf(stderr, "No valid UPNP Internet Gateway Device found.\n");
			if(igdStatus > 0)
			{
				RsInfo() << __PRETTY_FUNCTION__ << " " << upcd->urls.controlURL
				         << " is not a router: not used" << std::endl;
				FreeUPNPUrls(&(upcd->urls));
			}
		}


		freeUPNPDevlist(upcd->devlist);
		upcd->devlist = 0;
	}
	else
	{
		fprintf(stderr, "No IGD UPnP Device found on the network !\n");
	}

	/* MODIFY STATE */
	dataMtx.lock(); /* LOCK MUTEX */

	upnpState = RS_UPNP_S_UNAVAILABLE;
	delete upcd;
	upnpConfig = NULL;

	dataMtx.unlock(); /* UNLOCK MUTEX */

	/* done, FAILED -> NOT AVAILABLE */

	return 0;
}

bool upnphandler::printUPnPState()
{
	uPnPConfigData *config = nullptr;
	{
		RS_STACK_MUTEX(dataMtx);
		/* A router that refused the redirections, or did not answer, has
		 * nothing to list. */
		if (upnpState == RS_UPNP_S_ACTIVE) config = upnpConfig;
	}

	if (config)
	{
		DisplayInfos(&(config -> urls), &(config->data));
		GetConnectionStatus(&(config -> urls), &(config->data));
		ListRedirections(&(config -> urls), &(config->data));
	}
	else
	{
		std::cerr << "UPNP not Active" << std::endl;
	}

	return 1;
}


bool upnphandler::checkUPnPActive()
{
	RS_STACK_MUTEX(netMtx);

	uPnPConfigData *config = nullptr;
	struct sockaddr_in localAddr;
	unsigned short extPort = 0;
	{
		RS_STACK_MUTEX(dataMtx);
		if (upnpState > RS_UPNP_S_READY) config = upnpConfig;
		localAddr = upnp_iaddr;
		extPort = eport_curr;
	}

	if (config)
	{
		char eprot1[] = "TCP";
		char eprot2[] = "UDP";

		char in_addr[256];
		char in_port1[256];
		char in_port2[256];
		char eport1[256];
		char eport2[256];

		uint32_t linaddr = ntohl(localAddr.sin_addr.s_addr);

		snprintf(in_port1, 256, "%d", ntohs(localAddr.sin_port));
		snprintf(in_port2, 256, "%d", ntohs(localAddr.sin_port));

		snprintf(in_addr, 256, "%d.%d.%d.%d",
			((linaddr >> 24) & 0xff),
			((linaddr >> 16) & 0xff),
			((linaddr >> 8) & 0xff),
			((linaddr >> 0) & 0xff));

		snprintf(eport1, 256, "%d", extPort);
		snprintf(eport2, 256, "%d", extPort);

		std::cerr << "upnphandler::checkUPnPState()";
		std::cerr << " Checking Redirection: InAddr: " << in_addr;
		std::cerr << " InPort: " << in_port1;
		std::cerr << " ePort: " << eport1;
		std::cerr << " eProt: " << eprot1;
		std::cerr << std::endl;


		bool tcpOk = TestRedirect(&(config -> urls), &(config->data),
				in_addr, in_port1, eport1, eprot1);
		bool udpOk = TestRedirect(&(config -> urls), &(config->data),
				in_addr, in_port2, eport2, eprot2);

		if ((!tcpOk) || (!udpOk))
		{
			std::cerr << "upnphandler::checkUPnPState() ... Redirect Expired, restarting";
			std::cerr << std::endl;

			RS_STACK_MUTEX(dataMtx);
			toStop = true;
			toStart = true;
		}
	}

	return true;
}

class upnpThreadData
{
	public:
		upnphandler *handler;
		bool start;
		bool stop;
};

	/* Thread routines */
extern "C" void* doSetupUPnP(void* p)
{
	upnpThreadData *data = (upnpThreadData *) p;
	if ((!data) || (!data->handler))
	{
		pthread_exit(NULL);
	}

	/* publish it! */
	data->handler->setup_upnp(data->start, data->stop);

	delete data;
	pthread_exit(NULL);

	return NULL;
}

void upnphandler::setup_upnp(bool start, bool stop)
{
	RS_STACK_MUTEX(netMtx);

	if (stop)
	{
		shutdown_upnp();
	}
	else if (start)
	{
		/* Another thread may have done it while this one waited for netMtx. */
		RS_STACK_MUTEX(dataMtx);
		start = toStart;
	}

	if (start)
	{
		initUPnPState();
		start_upnp();
	}

	printUPnPState();
}

bool upnphandler::background_setup_upnp(bool start, bool stop)
{
	pthread_t tid;

	/* launch thread */
	upnpThreadData *data = new upnpThreadData();
	data->handler = this;
	data->start = start;
	data->stop = stop;

	if(!pthread_create(&tid, 0, &doSetupUPnP, (void *) data))
	{
		pthread_detach(tid); /* so memory is reclaimed in linux */
		/* On Windows this detached thread leaks one handle (winpthreads, mingw-w64 issue 190): see RS_THREAD_JOIN_FINISHED in util/rsthreads.cc */
		return true;
	}
        else
        {
            delete data ;
            std::cerr << "(EE) Failed to start upnp thread." << std::endl;
            return false ;
        }
}

bool upnphandler::start_upnp()
{
	uPnPConfigData *config = nullptr;
	struct sockaddr_in localAddr;
	unsigned short setIport = 0; /* the ports as set when the exchange starts */
	unsigned short setEport = 0;
	unsigned short extPort = 0;  /* the external port asked for */
	{
		RS_STACK_MUTEX(dataMtx);

		config = upnpConfig;
		if (!((upnpState >= RS_UPNP_S_READY) && (config)))
		{
			std::cerr << "upnphandler::start_upnp() Not Ready";
			std::cerr << std::endl;
			return false;
		}

		/* if we're to load -> load */
		/* select external ports */
		setIport = iport;
		setEport = eport;
		eport_curr = eport;
		if (!eport_curr)
		{
			/* use local port if eport is zero */
			eport_curr = iport;
			std::cerr << "Using LocalPort for extPort!";
			std::cerr << std::endl;
		}

		if (!eport_curr)
		{
			std::cerr << "Invalid eport ... ";
			std::cerr << std::endl;
			return false;
		}

		extPort = eport_curr;
		upnp_iaddr.sin_port = htons(iport);
		localAddr = upnp_iaddr;
	}

	char eprot1[] = "TCP";
	char eprot2[] = "UDP";

	/* our port */
	char in_addr[256];
	char in_port1[256];
	char in_port2[256];
	char eport1[256];
	char eport2[256];

	uint32_t linaddr = ntohl(localAddr.sin_addr.s_addr);

	snprintf(in_port1, 256, "%d", ntohs(localAddr.sin_port));
	snprintf(in_port2, 256, "%d", ntohs(localAddr.sin_port));
	snprintf(in_addr, 256, "%d.%d.%d.%d",
		 ((linaddr >> 24) & 0xff),
		 ((linaddr >> 16) & 0xff),
		 ((linaddr >> 8) & 0xff),
		 ((linaddr >> 0) & 0xff));

	snprintf(eport1, 256, "%d", extPort);
	snprintf(eport2, 256, "%d", extPort);

	std::cerr << "Attempting Redirection: InAddr: " << in_addr;
	std::cerr << " InPort: " << in_port1;
	std::cerr << " ePort: " << eport1;
	std::cerr << " eProt: " << eprot1;
	std::cerr << std::endl;

	unsigned int newState = RS_UPNP_S_ACTIVE;
	if (!SetRedirectAndTest(&(config -> urls), &(config->data),
	                        in_addr, in_port1, eport1, eprot1,
	                        NULL /*leaseDuration*/, "RetroShare_TCP" /*description*/,
	                        0))
	{
		newState = RS_UPNP_S_TCP_FAILED;
	}
	else if (!SetRedirectAndTest(&(config -> urls), &(config->data),
	                             in_addr, in_port2, eport2, eprot2,
	                             NULL /*leaseDuration*/, "RetroShare_UDP" /*description*/,
		                         0))
	{
		newState = RS_UPNP_S_UDP_FAILED;
	}


	/* now store the external address */
	char externalIPAddress[32] = { 0 }; /* not written when the router does not answer */
	UPNP_GetExternalIPAddress(config -> urls.controlURL,
#if MINIUPNPC_API_VERSION >= -2//1.4 2010/12/09
	                          config->data.first.servicetype,
#else
#if MINIUPNPC_API_VERSION >= -7//1.0 2006/09/04
	                          config->data.servicetype,
#else
#error MINIUPNPC_API_VERSION is not defined. You may define one follow miniupnpc library version
#endif
#endif
	                          externalIPAddress);

	RS_STACK_MUTEX(dataMtx);

	upnpState = newState;
	sockaddr_clear(&upnp_eaddr);

	if(externalIPAddress[0])
	{
		std::cerr << "Stored External address: " << externalIPAddress;
		std::cerr << ":" << extPort;
		std::cerr << std::endl;

		inet_aton(externalIPAddress, &(upnp_eaddr.sin_addr));
		upnp_eaddr.sin_family = AF_INET;
		upnp_eaddr.sin_port = htons(extPort);
	}
	else
	{
		std::cerr << "FAILED To get external Address";
		std::cerr << std::endl;
	}

	/* A port changed during the exchange: these redirections are already out of
	 * date, start again at the next enable(). */
	toStart = (iport != setIport) || (eport != setEport);

	return true;

}

bool upnphandler::shutdown_upnp()
{
	uPnPConfigData *config = nullptr;
	unsigned short extPort = 0;
	{
		RS_STACK_MUTEX(dataMtx);

		config = upnpConfig;
		if (!((upnpState >= RS_UPNP_S_READY) && (config)))
		{
			return false;
		}
		extPort = eport_curr;
	}

	char eprot1[] = "TCP";
	char eprot2[] = "UDP";

	/* always attempt this (unless no port number) */
	if (extPort > 0)
	{
		/* A router that does not answer cannot remove the mappings, and each
		 * attempt would hold the shutdown for seconds. */
		if (!igdAnswers(config->urls.controlURL, 1000))
		{
			std::cerr << "upnphandler::shutdown_upnp() the router at "
			          << config->urls.controlURL << " does not answer:"
			          << " its port mappings are left in place" << std::endl;
			RS_STACK_MUTEX(dataMtx);
			upnpState = RS_UPNP_S_READY;
			toStop = false;
			return true;
		}


		char eport1[256];
		char eport2[256];

		snprintf(eport1, 256, "%d", extPort);
		snprintf(eport2, 256, "%d", extPort);

		std::cerr << "Attempting To Remove Redirection: port: " << eport1;
		std::cerr << " Prot: " << eprot1;
		std::cerr << std::endl;

		RemoveRedirect(&(config -> urls), &(config->data),
				eport1, eprot1);


		std::cerr << "Attempting To Remove Redirection: port: " << eport2;
		std::cerr << " Prot: " << eprot2;
		std::cerr << std::endl;

		RemoveRedirect(&(config -> urls), &(config->data),
				eport2, eprot2);

		RS_STACK_MUTEX(dataMtx);
		upnpState = RS_UPNP_S_READY;
		toStop = false;
	}

	return true;

}

/************************ External Interface *****************************
 *
 *
 *
 */


upnphandler::upnphandler()
	: netMtx("upnpNetwork"), dataMtx("upnpState"),
	toEnable(false), toStart(false), toStop(false),
	iport(0), eport(0), eport_curr(0),
	upnpState(RS_UPNP_S_UNINITIALISED),
	upnpConfig(NULL)
{
	return;
}

upnphandler::~upnphandler()
{
		return;
}

	/* RsIface */
void  upnphandler::enable(bool active)
{
	dataMtx.lock();   /***  LOCK MUTEX  ***/

	if (active != toEnable)
	{
		if (active)
		{
			toStart = true;
		}
		else
		{
			toStop = true;
		}
	}
	toEnable = active;

	bool start = toStart;

	dataMtx.unlock(); /*** UNLOCK MUTEX ***/

	if (start)
	{
		/* make background thread to startup UPnP */
		background_setup_upnp(true, false);
	}


}


void    upnphandler::shutdown()
{
	/* blocking call to shutdown upnp */

	RS_STACK_MUTEX(netMtx);
	shutdown_upnp();
}


void    upnphandler::restart()
{
	/* non-blocking call to shutdown upnp, and startup again. */
	background_setup_upnp(true, true);
}



bool    upnphandler::getEnabled()
{
	dataMtx.lock();   /***  LOCK MUTEX  ***/

	bool on = toEnable;

	dataMtx.unlock(); /*** UNLOCK MUTEX ***/

	return on;
}

bool    upnphandler::getActive()
{
	dataMtx.lock();   /***  LOCK MUTEX  ***/

	bool on = (upnpState == RS_UPNP_S_ACTIVE);

	dataMtx.unlock(); /*** UNLOCK MUTEX ***/

	return on;
}

	/* the address that the listening port is on */
void    upnphandler::setInternalPort(unsigned short iport_in)
{
//	std::cerr << "UPnPHandler::setInternalAddress() pre Lock!" << std::endl;
	dataMtx.lock();   /***  LOCK MUTEX  ***/
//	std::cerr << "UPnPHandler::setInternalAddress() postLock!" << std::endl;

	std::cerr << "UPnPHandler::setInternalPort(" << iport_in << ") current port: ";
	std::cerr << iport << std::endl;

	if (iport != iport_in)
	{
		iport = iport_in;
		if ((toEnable) &&
			(upnpState == RS_UPNP_S_ACTIVE))
		{
			toStop  = true;
			toStart = true;
		}
	}
	dataMtx.unlock(); /*** UNLOCK MUTEX ***/
}

void    upnphandler::setExternalPort(unsigned short eport_in)
{
//	std::cerr << "UPnPHandler::getExternalPort() pre Lock!" << std::endl;
	dataMtx.lock();   /***  LOCK MUTEX  ***/
//	std::cerr << "UPnPHandler::getExternalPort() postLock!" << std::endl;

	std::cerr << "UPnPHandler::setExternalPort(" << eport_in << ") current port: ";
	std::cerr << eport << std::endl;

	/* flag both shutdown/start -> for restart */
	if (eport != eport_in)
	{
		eport = eport_in;
		if ((toEnable) &&
			(upnpState == RS_UPNP_S_ACTIVE))
		{
			toStop  = true;
			toStart = true;
		}
	}

	dataMtx.unlock(); /*** UNLOCK MUTEX ***/
}

/* as determined by uPnP */
bool upnphandler::getInternalAddress(struct sockaddr_storage &addr)
{
	RS_STACK_MUTEX(dataMtx);

	// copy to universal addr.
	sockaddr_storage_clear(addr);
	sockaddr_storage_setipv4(addr, &upnp_iaddr);

	bool valid = (upnpState >= RS_UPNP_S_ACTIVE);

	Dbg2() << __PRETTY_FUNCTION__ << " valid: " << valid
	       << " addr: " << addr << std::endl;

	return valid;
}

bool upnphandler::getExternalAddress(sockaddr_storage &addr)
{
	RS_STACK_MUTEX(dataMtx);

	// copy to universal addr.
	sockaddr_storage_clear(addr);
	sockaddr_storage_setipv4(addr, &upnp_eaddr);

	bool valid = (upnpState == RS_UPNP_S_ACTIVE);

	Dbg2() << __PRETTY_FUNCTION__ << " valid: " << valid
	       << " addr: " << addr << std::endl;

	return valid;
}

