/*******************************************************************************
 * libretroshare/src/rsserver: p3face-config.cc                                *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2004-2006 by Robert Fernie.                                       *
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

#include "rsserver/p3face.h"
#include "ft/ftcontroller.h"

#include <iostream>
#include "pqi/authssl.h"
#include "pqi/authgpg.h"
#include "retroshare/rsinit.h"
#include "plugins/pluginmanager.h"
#include "util/rsdebug.h"

#ifdef RS_JSONAPI
#	include "jsonapi/jsonapi.h"
#endif // ifdef RS_JSONAPI

#include <sys/time.h>
#include "util/rstime.h"

#include "pqi/p3peermgr.h"
#include "pqi/p3netmgr.h"
#include "tcponudp/rsudpstack.h"
#ifdef RS_USE_BITDHT
#include "dht/p3bitdht.h"
#endif


// TO SHUTDOWN THREADS.
#ifdef RS_ENABLE_GXS

#include "services/autoproxy/rsautoproxymonitor.h"

#include "services/p3idservice.h"
#include "services/p3gxscircles.h"
#include "services/p3wiki.h"
#include "services/p3posted.h"
#include "services/p3photoservice.h"
#include "services/p3gxsforums.h"
#include "services/p3gxschannels.h"
#include "services/p3wire.h"

#endif

/****************************************/
/* RsIface Config */
/* Config */

void RsServer::setShutdownRequestHandler(const std::function<void()>& handler)
{
	RS_STACK_MUTEX(mShutdownRequestMtx);
	mShutdownRequestHandler = handler;
}

void RsServer::requestShutdown()
{
	std::function<void()> handler;
	{
		RS_STACK_MUTEX(mShutdownRequestMtx);
		handler = mShutdownRequestHandler;
	}

	RsInfo() << "shutdown: requested, "
	         << (handler ? "handed to the front end" : "no front end handler, stopping the core");

	if(handler) handler();
	else rsGlobalShutDown();
}

void RsServer::ConfigFinalSave()
{
	/* The progress of the downloads is saved every few minutes: what was
	 * downloaded since then is saved now with the rest of the configuration. */
	if(mFtServer && mFtServer->getController())
		mFtServer->getController()->indicateTransfersChanged();

#ifdef RS_AUTOLOGIN
	if(RsInit::autoLoginForgetRequested())
	{
		RsInfo() << "Auto-login was turned off: clearing the stored password, if any";
		RsInit::RsClearAutoLogin();
	}
#endif // RS_AUTOLOGIN

	//AuthSSL::getAuthSSL()->FinalSaveCertificates();
	mConfigMgr->completeConfiguration();
}

void RsServer::startServiceThread(RsTickingThread *t, const std::string &threadName)
{
    t->start(threadName) ;
    mRegisteredServiceThreads.push_back(t) ;
}

#include <chrono>
#include "util/rsdebug.h"
#include "util/rsshutdownprobe.h"

namespace {
/* One timestamped line per shutdown step, with its duration. The GUI's own
 * lines are not timestamped on every platform, so these are what dates the
 * steps of a shutdown in a log. */
struct ShutdownStep
{
	std::string name;
	std::chrono::steady_clock::time_point t0;
	RsShutdownMem mem0; // Windows: page faults and working set of the step
	explicit ShutdownStep(const std::string& n) : name(n), t0(std::chrono::steady_clock::now()),
	    mem0(RsShutdownMem::now())
	{
		RsShutdownStepStart::current().t0 = t0;
		RsShutdownStepStart::current().mem = mem0;
		RsInfo() << "shutdown: " << name << "...";
	}
	~ShutdownStep()
	{
		auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		RsInfo() << "shutdown: " << name << " done in " << ms << " ms" << RsShutdownMem::now().since(mem0);
	}
};
}

void RsServer::rsGlobalShutDown()
{
	ShutdownStep total("rsGlobalShutDown");
	bool wasReady = coreReady;
	coreReady = false;

#ifdef RS_JSONAPI
	/* Stop the JSON API before anything else. Plugins delete their
	 * JsonApiResourceProvider in stopPlugins() below, while the restbed service
	 * still holds the resources that provider handed out -- their handlers
	 * capture it, so serving a request in that window dereferences freed
	 * memory. The window is not small: everything between stopPlugins() and the
	 * end of this function can take tens of seconds, and a web interface polls
	 * throughout. Stopping first also keeps an API client from touching the
	 * configuration after ConfigFinalSave().
	 *
	 * Not inside the wasReady branch: retroshare-service and Android start the
	 * JSON API before login, so a shutdown from that state must stop it too. */
	if(rsJsonApi) { ShutdownStep s("stop JSON API"); rsJsonApi->fullstop(); }
#endif

	if(wasReady)
	{
		/* Close the incoming-connection listener FIRST, before anything else.
		 * The steps below (config save, plugin stop, UPnP teardown and above all
		 * the auto-proxy shutdown) can take >20s, during which the RsServer tick
		 * thread is still alive and keeps ticking the listener. Left open, it goes
		 * on accepting TCP connections and completing full SSL+PGP handshakes right
		 * up to the last second before the databases close -- creating per-peer
		 * state (sockets, streamer threads) that races the teardown of the static
		 * SmallObject allocator. Closing the accept socket now admits no new peer
		 * for the whole shutdown; fullstopAllThreads() below then drains the
		 * already-connected ones. */
		if(pqih) { ShutdownStep s("close listener"); pqih->stopListener(); }

		/* Then stop the RsServer tick thread and close the links to our
		 * friends, before the final save. Left open, the links keep receiving
		 * during the steps below, seconds long: a mail or a chat line that a
		 * friend sends meanwhile is taken from him and never saved. Closed now,
		 * the friends get our TLS close at once, and what they write next waits
		 * for our next start. Same order as at the end of this function, which
		 * then finds both stopped. */
		fullstop();
		if(pqih) pqih->fullstopAllThreads();

		// save configuration before exit
		{ ShutdownStep s("save configuration"); ConfigFinalSave(); }

		{ ShutdownStep s("stop plugins"); mPluginsManager->stopPlugins(pqih); }

		/* Handles UPnP */
		{ ShutdownStep s("network manager shutdown (UPnP)"); mNetMgr->shutdown(); }

		{ ShutdownStep s("stop auto proxies"); rsAutoProxyMonitor::instance()->stopAllRSShutdown(); }

		ShutdownStep services_step("stop service threads");

		/* Signal every service thread first, then wait for them. Each tick
		 * starts with an uninterruptible sleep (0.5 s for the GXS net
		 * services), so stopping them one at a time costs the sum of those
		 * sleeps (~5 s) instead of the longest one. */
		for(RsTickingThread* service: mRegisteredServiceThreads)
			service->askForStop();
		for(RsTickingThread* service: mRegisteredServiceThreads)
			service->fullstop();

		// The next start registers its own threads.
		mRegisteredServiceThreads.clear();
	}

	{ ShutdownStep s("stop RsServer tick thread"); fullstop(); }

	/* Stop the per-peer network I/O threads (pqithreadstreamer). They are
	 * otherwise never stopped at shutdown and keep deserialising incoming
	 * packets, which crashes/floods the log once the static SmallObject
	 * allocator and its mutex are destroyed during process teardown.
	 * Must run after fullstop() so the RsServer tick thread is no longer
	 * iterating the peer list concurrently. */
	if(pqih) { ShutdownStep s("stop peer streamer threads"); pqih->fullstopAllThreads(); }

	/* Stop the file transfer / file sharing threads (data multiplexer,
	 * controller, extra list, directory watcher, hash cache). Everything they work
	 * on reaches them through the RsServer tick thread (turtle, ftServer::tick)
	 * or the per-peer streamer threads (p3Service::recv() runs on the streamer
	 * thread), both stopped above, so by now they are idle and stop within a
	 * second. */
	if(mFtServer) { ShutdownStep s("stop file transfer threads"); mFtServer->StopThreads(); }

	/* Stop the DHT thread, then the receiving thread of each UDP stack, and
	 * free their ports: nothing sends through them any more, and a core
	 * started again in the same process must be able to bind the same port. */
	{
		ShutdownStep s("stop DHT thread, close UDP stacks");
#ifdef RS_USE_BITDHT
		if(mBitDht) mBitDht->stop();
		mBitDht = nullptr;
#endif
		for(UdpStack* stack: mUdpStacks)
			stack->close();
		mUdpStacks.clear();
	}

	{ ShutdownStep s("AuthPGP exit"); AuthPGP::exit(); }

    // close all databases

    for(auto db:mRegisteredDataServices)
    {
        ShutdownStep s("close database " + db->dbName());
        delete db;
    }

    // The next start registers its own databases.
    mRegisteredDataServices.clear();

	// The configurations it holds belong to the services stopped and deleted
	// above: nothing can be saved through it any more. The next start makes
	// its own; until then configManager() answers that there is none.
	delete mConfigMgr;
	mConfigMgr = nullptr;

	mShutdownCallback(0);
}
