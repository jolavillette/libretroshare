/*******************************************************************************
 * libretroshare/src/pqi: p3peermgr.cc                                         *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright (C) 2007-2011  Robert Fernie <retroshare@lunamutt.com>            *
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
#include <vector>    // for std::vector
#include <algorithm> // for std::shuffle
#include <random>    // std::default_random_engine
#include <chrono>    // std::chrono::system_clock
#include <cstdlib>   // getenv

#include "rsserver/p3face.h"
#include "util/rsnet.h"
#include "pqi/authgpg.h"
#include "pqi/authssl.h"

#include "pqi/p3peermgr.h"
#include "pqi/p3linkmgr.h"
#include "pqi/p3netmgr.h"
#include "pqi/p3historymgr.h"
#include "pqi/pqinetwork.h"        // for getLocalAddresses

#include "util/rsprint.h"
#include "util/rsstring.h"
#include "util/rsdebug.h"

#include "rsitems/rsconfigitems.h"

#include "retroshare/rsiface.h" // Needed for rsicontrol (should remove this dependancy)
#include "retroshare/rspeers.h" // Needed for Group Parameters.
#include "retroshare/rsbanlist.h" // Needed for banned IPs

/* Network setup States */

//Defined and used in /libretroshare/src/pqi/p3netmgr.cc
//const uint32_t RS_NET_NEEDS_RESET = 	0x0000;
//const uint32_t RS_NET_UNKNOWN = 	0x0001;
//const uint32_t RS_NET_UPNP_INIT = 	0x0002;
//const uint32_t RS_NET_UPNP_SETUP =  	0x0003;
//const uint32_t RS_NET_EXT_SETUP =  	0x0004;
//const uint32_t RS_NET_DONE =    	0x0005;
//const uint32_t RS_NET_LOOPBACK =    	0x0006;
//const uint32_t RS_NET_DOWN =    	0x0007;

//const uint32_t MIN_TIME_BETWEEN_NET_RESET = 		5;

//const uint32_t PEER_IP_CONNECT_STATE_MAX_LIST_SIZE =     	4;

static struct RsLog::logInfo p3peermgrzoneInfo = {RsLog::Default, "p3peermgr"};
#define p3peermgrzone &p3peermgrzoneInfo

/****
 * #define PEER_DEBUG 1
 * #define PEER_DEBUG_LOG 1
 ***/

#define MAX_AVAIL_PERIOD 230 //times a peer stay in available state when not connected
#define MIN_RETRY_PERIOD 140

/* Debug probe: one line for every address that enters the address history
 * of a node, ours or a friend's, with the way it came. On by default on
 * Android, elsewhere when RS_ADDR_PROBE is set. */
static bool addrProbe()
{
#ifdef __ANDROID__
	return true;
#else
	static const bool on = getenv("RS_ADDR_PROBE") != nullptr;
	return on;
#endif
}

/* Set by the callers of updateAddressList(), for the probe lines; "config"
 * while the saved lists are read, which logs nothing. */
static thread_local std::string tAddrProbeOrigin;

void addrProbeSetOrigin(const std::string& origin) { tAddrProbeOrigin = origin; }

static std::string addrProbeWay(const char* way)
{
	return tAddrProbeOrigin.empty() ? std::string(way)
	                                : std::string(way) + ", " + tAddrProbeOrigin;
}

static void addrProbeLogNew( const RsPeerId& id, const pqiIpAddrSet& before,
                             const pqiIpAddrSet& after, const std::string& way )
{
	if(!addrProbe() || tAddrProbeOrigin == "config") return;

	auto known = [](const pqiIpAddrList& list, const pqiIpAddress& addr)
	{
		for(const pqiIpAddress& a: list.mAddrs)
			if(sockaddr_storage_same(a.mAddr, addr.mAddr)) return true;
		return false;
	};
	rstime_t now = time(nullptr);
	auto logNew = [&]( const pqiIpAddrList& oldList,
	                   const pqiIpAddrList& newList, const char* kind )
	{
		for(const pqiIpAddress& a: newList.mAddrs)
			if(!known(oldList, a))
				RsInfo() << "ADDR-PROBE " << id << " new " << kind << " "
				         << sockaddr_storage_tostring(a.mAddr) << " seen "
				         << now - a.mSeenTime << " s ago, " << way
				         << std::endl;
	};
	logNew(before.mLocal, after.mLocal, "local");
	logNew(before.mExt, after.mExt, "ext");
}

static const std::string kConfigDefaultProxyServerIpAddr = "127.0.0.1";
static const uint16_t    kConfigDefaultProxyServerPortTor = 9050; // standard port.
static const uint16_t    kConfigDefaultProxyServerPortI2P = 4447; // I2Pd's standard port

static const std::string kConfigKeyExtIpFinder = "USE_EXTR_IP_FINDER";
static const std::string kConfigKeyNormalFriendsThroughTor = "NORMAL_FRIENDS_THROUGH_TOR";
static const std::string kConfigKeyProxyServerIpAddrTor = "PROXY_SERVER_IPADDR";
static const std::string kConfigKeyProxyServerPortTor = "PROXY_SERVER_PORT";
static const std::string kConfigKeyProxyServerIpAddrI2P = "PROXY_SERVER_IPADDR_I2P";
static const std::string kConfigKeyProxyServerPortI2P = "PROXY_SERVER_PORT_I2P";
static const std::string kConfigKeyNoDialNode = "NO_DIAL_NODE"; // one pair per node

/* Followed by the SSL id of a friend whose PGP key is not known yet */
static const std::string kConfigKeyFriendName = "FRIEND_NAME_";
static const std::string kConfigKeyFriendFingerprint = "FRIEND_FPR_";
static const std::string kConfigKeyFriendVersion = "FRIEND_VERSION_"; // followed by the SSL id of the friend

void  printConnectState(std::ostream &out, peerState &peer);

peerState::peerState()
	:skip_pgp_signature_validation(false),netMode(RS_NET_MODE_UNKNOWN), vs_disc(RS_VS_DISC_FULL), vs_dht(RS_VS_DHT_FULL), lastcontact(0),
	 hiddenNode(false), hiddenPort(0), hiddenType(RS_HIDDEN_TYPE_NONE)
{
        sockaddr_storage_clear(localaddr);
        sockaddr_storage_clear(serveraddr);

	return;
}

std::string textPeerConnectState(peerState &state)
{
	std::string out = "Id: " + state.id.toStdString() + "\n";
	rs_sprintf_append(out, "NetMode: %lu\n", state.netMode);
	rs_sprintf_append(out, "VisState: Disc: %u Dht: %u\n", state.vs_disc, state.vs_dht);

	out += "laddr: ";
	out += sockaddr_storage_tostring(state.localaddr);
	out += "\neaddr: ";
	out += sockaddr_storage_tostring(state.serveraddr);
	out += "\n";

	return out;
}


p3PeerMgrIMPL::p3PeerMgrIMPL(const RsPeerId& ssl_own_id, const RsPgpId& gpg_own_id, const std::string& gpg_own_name, const std::string& ssl_own_location)
	:p3Config(), mPeerMtx("p3PeerMgr"), mStatusChanged(false)
{

	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		mLinkMgr = NULL;
		mNetMgr = NULL;

		/* setup basics of own state */
		mOwnState.id = ssl_own_id ;
		mOwnState.gpg_id = gpg_own_id ;
		mOwnState.name = gpg_own_name ;
		mOwnState.location = ssl_own_location ;
		mOwnState.netMode = RS_NET_MODE_UPNP; // Default to UPNP.
		mOwnState.vs_disc = RS_VS_DISC_FULL;
		mOwnState.vs_dht = RS_VS_DHT_FULL;

		// setup default ProxyServerAddress.
		// Tor
		sockaddr_storage_clear(mProxyServerAddressTor);
		sockaddr_storage_ipv4_aton(mProxyServerAddressTor,
				kConfigDefaultProxyServerIpAddr.c_str());
		sockaddr_storage_ipv4_setport(mProxyServerAddressTor,
				kConfigDefaultProxyServerPortTor);
		// I2P
		sockaddr_storage_clear(mProxyServerAddressI2P);
		sockaddr_storage_ipv4_aton(mProxyServerAddressI2P,
				kConfigDefaultProxyServerIpAddr.c_str());
		sockaddr_storage_ipv4_setport(mProxyServerAddressI2P,
				kConfigDefaultProxyServerPortI2P);

		mProxyServerStatusTor = RS_NET_PROXY_STATUS_UNKNOWN ;
		mProxyServerStatusI2P = RS_NET_PROXY_STATUS_UNKNOWN;

        // Init standard groups.

        const int standardGroupCount = 5;
        const RsNodeGroupId   standardGroupIds  [standardGroupCount] = { RS_GROUP_ID_FRIENDS,           RS_GROUP_ID_FAMILY,           RS_GROUP_ID_COWORKERS,           RS_GROUP_ID_OTHERS,           RS_GROUP_ID_FAVORITES };
        const char           *standardGroupNames[standardGroupCount] = { RS_GROUP_DEFAULT_NAME_FRIENDS, RS_GROUP_DEFAULT_NAME_FAMILY, RS_GROUP_DEFAULT_NAME_COWORKERS, RS_GROUP_DEFAULT_NAME_OTHERS, RS_GROUP_DEFAULT_NAME_FAVORITES };

        for(uint32_t k=0;k<standardGroupCount;++k)
            if(groupList.find(standardGroupIds[k]) == groupList.end())
            {
                RsGroupInfo info ;
                info.id = standardGroupIds[k];
                info.name = standardGroupNames[k];
                info.flag |= RS_GROUP_FLAG_STANDARD;

                groupList[info.id] = info;
            }
	}

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgr() Startup" << std::endl;
#endif


	return;
}

void    p3PeerMgrIMPL::setManagers(p3LinkMgrIMPL *linkMgr, p3NetMgrIMPL *netMgr)
{
	mLinkMgr = linkMgr;
	mNetMgr = netMgr;
}


bool p3PeerMgrIMPL::setupHiddenNode(const std::string &hiddenAddress, const uint16_t hiddenPort)
{
	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::setupHiddenNode()";
		std::cerr << " Address: " << hiddenAddress;
		std::cerr << " Port: " << hiddenPort;
		std::cerr << std::endl;
#endif

		mOwnState.hiddenNode = true;
		mOwnState.hiddenPort = hiddenPort;
		mOwnState.hiddenDomain = hiddenAddress;
		mOwnState.hiddenType = hiddenDomainToHiddenType(hiddenAddress);
	}

	forceHiddenNode();
	return true;
}


bool p3PeerMgrIMPL::forceHiddenNode()
{
	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/
		if (RS_NET_MODE_HIDDEN != mOwnState.netMode)
		{
#ifdef PEER_DEBUG
			std::cerr << "p3PeerMgrIMPL::forceHiddenNode() Required!";
			std::cerr << std::endl;
#endif
		}
		mOwnState.hiddenNode = true;
		mOwnState.hiddenType = hiddenDomainToHiddenType(mOwnState.hiddenDomain);

		// force external address - otherwise its invalid.
		sockaddr_storage_clear(mOwnState.serveraddr);
		sockaddr_storage_ipv4_aton(mOwnState.serveraddr, "0.0.0.0");
		sockaddr_storage_ipv4_setport(mOwnState.serveraddr, 0);
	}

	setOwnNetworkMode(RS_NET_MODE_HIDDEN);

	// switch off DHT too.
	setOwnVisState(mOwnState.vs_disc, RS_VS_DHT_OFF);

	// Force the Port.
	struct sockaddr_storage loopback;
	sockaddr_storage_clear(loopback);
	sockaddr_storage_ipv4_aton(loopback, "127.0.0.1");
	uint16_t port = sockaddr_storage_port(mOwnState.localaddr);
	sockaddr_storage_ipv4_setport(loopback, port);

	setLocalAddress(AuthSSL::getAuthSSL()->OwnId(), loopback);

	mNetMgr->setIPServersEnabled(false);

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/
	return true;
}


bool p3PeerMgrIMPL::setOwnNetworkMode(uint32_t netMode)
{
	bool changed = false;
	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::setOwnNetworkMode() :";
		std::cerr << " Existing netMode: " << mOwnState.netMode;
		std::cerr << " Input netMode: " << netMode;
		std::cerr << std::endl;
#endif

		if (mOwnState.netMode != (netMode & RS_NET_MODE_ACTUAL))
		{
			mOwnState.netMode = (netMode & RS_NET_MODE_ACTUAL);
            IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/
			changed = true;
		}
	}

	// Pass on Flags to NetMgr.
	mNetMgr->setNetworkMode((netMode & RS_NET_MODE_ACTUAL));
	return changed;
}

bool p3PeerMgrIMPL::setOwnVisState(uint16_t vs_disc, uint16_t vs_dht)
{
	bool changed = false;
	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		std::string out;
		rs_sprintf(out, "p3PeerMgr::setOwnVisState() Existing vis: %u/%u Input vis: %u/%u",
				   mOwnState.vs_disc, mOwnState.vs_dht, vs_disc, vs_dht);
		rslog(RSL_WARNING, p3peermgrzone, out);

#ifdef PEER_DEBUG
		std::cerr << out.c_str() << std::endl;
#endif

		if (mOwnState.vs_disc != vs_disc || mOwnState.vs_dht != vs_dht)
		{
			mOwnState.vs_disc = vs_disc;
			mOwnState.vs_dht = vs_dht;
			changed = true;
            IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/
		}
	}

	// Pass on Flags to NetMgr.
	mNetMgr->setVisState(vs_disc, vs_dht);

	return changed;
}


/* Seconds between two changes of our external address that a single profile reports. */
static const rstime_t LONE_ADDRESS_REPORT_MIN_PERIOD = 1800;

static bool loneAddressReportTooEarly(rstime_t last)
{
    const rstime_t now = time(nullptr) ;
    return last <= now && now < last + LONE_ADDRESS_REPORT_MIN_PERIOD ;
}

void p3PeerMgrIMPL::tick()
{
    bool reportWaits ;
    {
        RS_STACK_MUTEX(mPeerMtx);
        reportWaits = mLoneAddressReportWaits && !loneAddressReportTooEarly(mLoneAddressReportTS);
        if(reportWaits) mLoneAddressReportWaits = false ;
    }
    if(reportWaits) applyReportedOwnAddress() ;

    static const rstime_t INTERVAL_BETWEEN_LOCATION_CLEANING = 300 ; // Remove unused locations and clean IPs every 10 minutes.

    static rstime_t last_friends_check = time(NULL) ; // first cleaning after 1 hour.

    rstime_t now = time(NULL) ;

    if(now > INTERVAL_BETWEEN_LOCATION_CLEANING + last_friends_check )
    {
#ifdef PEER_DEBUG
        std::cerr << "p3PeerMgrIMPL::tick(): cleaning unused locations." << std::endl ;
#endif

        rslog(RSL_WARNING, p3peermgrzone, "p3PeerMgr::tick() removeUnusedLocations()");

        removeUnusedLocations() ;

#ifdef PEER_DEBUG
        std::cerr << "p3PeerMgrIMPL::tick(): cleaning banned/old IPs." << std::endl ;
#endif
        removeBannedIps() ;
        removeOldAddresses() ;

        last_friends_check = now ;
    }
    else if(!mOldAddressesCleanedAtStart)
        removeOldAddresses() ;	// once at start, with the limits of the loaded configuration

    mOldAddressesCleanedAtStart = true ;
}


/********************************  Network Status  *********************************
 * Configuration Loading / Saving.
 */


const RsPeerId& p3PeerMgrIMPL::getOwnId()
{
    return AuthSSL::getAuthSSL()->OwnId();
}

bool p3PeerMgrIMPL::addToNoDialList(const RsPeerId& sslId)
{
	{
		RS_STACK_MUTEX(mPeerMtx);

		if(mFriendList.find(sslId) == mFriendList.end()) return false;
		if(!mNoDialList.insert(sslId).second) return true;
	}

	IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	mNetMgr->netAssistFriend(sslId, false);
	return true;
}

bool p3PeerMgrIMPL::removeFromNoDialList(const RsPeerId& sslId)
{
	bool dhtVisible = false;
	{
		RS_STACK_MUTEX(mPeerMtx);

		if(!mNoDialList.erase(sslId)) return false;

		auto it = mFriendList.find(sslId);
		dhtVisible = it != mFriendList.end() && it->second.vs_dht != RS_VS_DHT_OFF;
	}

	IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_NOW);

	if(!mLinkMgr->isOnline(sslId))
	{
		if(dhtVisible) mNetMgr->netAssistFriend(sslId, true);
		mLinkMgr->retryConnect(sslId);
	}
	return true;
}

bool p3PeerMgrIMPL::isInNoDialList(const RsPeerId& sslId)
{
	RS_STACK_MUTEX(mPeerMtx);
	return mNoDialList.find(sslId) != mNoDialList.end();
}

void p3PeerMgrIMPL::getNoDialList(std::set<RsPeerId>& sslIds)
{
	RS_STACK_MUTEX(mPeerMtx);
	sslIds = mNoDialList;
}


bool p3PeerMgrIMPL::getOwnNetStatus(peerState &state)
{
	RS_STACK_MUTEX(mPeerMtx);
	state = mOwnState;
	return true;
}

bool p3PeerMgrIMPL::isFriend(const RsPeerId& id)
{
#ifdef PEER_DEBUG_COMMON
                std::cerr << "p3PeerMgrIMPL::isFriend(" << id << ") called" << std::endl;
#endif
		RS_STACK_MUTEX(mPeerMtx);
        bool ret = (mFriendList.end() != mFriendList.find(id));
#ifdef PEER_DEBUG_COMMON
                std::cerr << "p3PeerMgrIMPL::isFriend(" << id << ") returning : " << ret << std::endl;
#endif
        return ret;
}

bool p3PeerMgrIMPL::setNodeProfile(const RsPeerId& ssl_id, const RsPgpId& pgp_id)
{
	{
		RS_STACK_MUTEX(mPeerMtx);

		auto it = mFriendList.find(ssl_id);
		if( it == mFriendList.end() || it->second.gpg_id == pgp_id
		        || it->second.skip_pgp_signature_validation ) return false;

		// The user can remove the profile at the same time
		if( pgp_id != AuthPGP::getPgpOwnId() && !AuthPGP::isPGPAccepted(pgp_id) )
			return false;

		RsWarn() << __PRETTY_FUNCTION__ << " node " << ssl_id
		         << " was recorded under profile " << it->second.gpg_id
		         << ", its certificate is signed by " << pgp_id
		         << ": corrected." << std::endl;

		it->second.gpg_id = pgp_id;
		it->second.name = AuthPGP::getPgpName(pgp_id);

		// Without an entry, loadList() gives all the permissions to the profile
		mFriendsPermissionFlags.insert(std::make_pair(pgp_id, RS_NODE_PERM_DEFAULT));
	}

	IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	return true;
}

bool p3PeerMgrIMPL::isSslOnlyFriend(const RsPeerId& id)
{
#ifdef PEER_DEBUG_COMMON
                std::cerr << "p3PeerMgrIMPL::isFriend(" << id << ") called" << std::endl;
#endif
		RS_STACK_MUTEX(mPeerMtx);
        auto it = mFriendList.find(id);
        bool ret = it != mFriendList.end() && it->second.skip_pgp_signature_validation ;

#ifdef PEER_DEBUG_COMMON
                std::cerr << "p3PeerMgrIMPL::isFriend(" << id << ") returning : " << ret << std::endl;
#endif
        return ret;
}

bool    p3PeerMgrIMPL::getPeerName(const RsPeerId &ssl_id, std::string &name)
{
	RS_STACK_MUTEX(mPeerMtx);

	/* check for existing */
	std::map<RsPeerId, peerState>::iterator it;
	it = mFriendList.find(ssl_id);
	if (it == mFriendList.end())
	{
		return false;
	}

	name = it->second.name + " (" + it->second.location + ")";
	return true;
}

bool    p3PeerMgrIMPL::getGpgId(const RsPeerId &ssl_id, RsPgpId &gpgId)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	/* check for existing */
	std::map<RsPeerId, peerState>::iterator it;
	it = mFriendList.find(ssl_id);
	if (it == mFriendList.end())
	{
		return false;
	}

	gpgId = it->second.gpg_id;
	return true;
}

/**** HIDDEN STUFF ****/

bool p3PeerMgrIMPL::isHidden()
{
	RS_STACK_MUTEX(mPeerMtx);
	return mOwnState.hiddenNode;
}

/**
 * @brief checks the hidden type of the own peer.
 * @param type type to check
 * @return true when the peer has the same hidden type than type
 */
bool	p3PeerMgrIMPL::isHidden(const uint32_t type)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/
	switch (type) {
	case RS_HIDDEN_TYPE_TOR:
		return mOwnState.hiddenType == RS_HIDDEN_TYPE_TOR;
		break;
	case RS_HIDDEN_TYPE_I2P:
		return mOwnState.hiddenType == RS_HIDDEN_TYPE_I2P;
		break;
	default:
#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::isHidden(" << type << ") unkown type -> false";
		std::cerr << std::endl;
#endif
		return false;
		break;
	}
}

bool    p3PeerMgrIMPL::isHiddenPeer(const RsPeerId &ssl_id)
{
	return isHiddenPeer(ssl_id, RS_HIDDEN_TYPE_NONE);
}

/**
 * @brief checks the hidden type of a given ssl id. When type RS_HIDDEN_TYPE_NONE is choosen it returns the 'hiddenNode' value instead
 * @param ssl_id to check
 * @param type type to check. Use RS_HIDDEN_TYPE_NONE to check 'hiddenNode' value
 * @return true when the peer has the same hidden type than type
 */
bool	p3PeerMgrIMPL::isHiddenPeer(const RsPeerId &ssl_id, const uint32_t type)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	/* check for existing */
	std::map<RsPeerId, peerState>::iterator it;
	it = mFriendList.find(ssl_id);
	if (it == mFriendList.end())
	{
#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::isHiddenPeer(" << ssl_id << ") Missing Peer => false";
		std::cerr << std::endl;
#endif

		return false;
	}

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::isHiddenPeer(" << ssl_id << ") = " << (it->second).hiddenNode;
	std::cerr << std::endl;
#endif
	switch (type) {
	case RS_HIDDEN_TYPE_TOR:
		return (it->second).hiddenType == RS_HIDDEN_TYPE_TOR;
		break;
	case RS_HIDDEN_TYPE_I2P:
		return (it->second).hiddenType == RS_HIDDEN_TYPE_I2P;
		break;
	default:
		return (it->second).hiddenNode;
		break;
	}
}

bool hasEnding (std::string const &fullString, std::string const &ending) {
	if (fullString.length() < ending.length())
		return false;

	return (0 == fullString.compare (fullString.length() - ending.length(), ending.length(), ending));
}

/**
 * @brief resolves the hidden type (tor or i2p) from a domain
 * @param domain to check
 * @return RS_HIDDEN_TYPE_TOR, RS_HIDDEN_TYPE_I2P or RS_HIDDEN_TYPE_NONE
 *
 * Tor: ^[a-z2-7]{16}\.onion$
 *
 * I2P: There is more than one address:
 *       - pub. key in base64
 *       - hash in base32 ( ^[a-z2-7]{52}\.b32\.i2p$ )
 *       - "normal" .i2p domains
 */
uint32_t p3PeerMgrIMPL::hiddenDomainToHiddenType(const std::string &domain)
{
	if(hasEnding(domain, ".onion"))
		return RS_HIDDEN_TYPE_TOR;
	if(hasEnding(domain, ".i2p"))
		return RS_HIDDEN_TYPE_I2P;

#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::hiddenDomainToHiddenType() unknown hidden type: " << domain;
		std::cerr << std::endl;
#endif
	return RS_HIDDEN_TYPE_UNKNOWN;
}

/**
 * @brief returns the hidden type of a peer
 * @param ssl_id peer id
 * @return hidden type
 */
uint32_t p3PeerMgrIMPL::getHiddenType(const RsPeerId &ssl_id)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	if (ssl_id == AuthSSL::getAuthSSL()->OwnId())
		return mOwnState.hiddenType;

	/* check for existing */
	std::map<RsPeerId, peerState>::iterator it;
	it = mFriendList.find(ssl_id);
	if (it == mFriendList.end())
	{
#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::getHiddenType(" << ssl_id << ") Missing Peer => false";
		std::cerr << std::endl;
#endif

		return false;
	}

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::getHiddenType(" << ssl_id << ") = " << (it->second).hiddenType;
	std::cerr << std::endl;
#endif
	return (it->second).hiddenType;
}

bool p3PeerMgrIMPL::isHiddenNode(const RsPeerId& id)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	if (id == AuthSSL::getAuthSSL()->OwnId())
		return mOwnState.hiddenNode ;
	else
	{
		std::map<RsPeerId,peerState>::const_iterator it = mFriendList.find(id);

		if (it == mFriendList.end())
		{
			std::cerr << "p3PeerMgrIMPL::isHiddenNode() Peer Not Found" << std::endl;
			return false;
		}
		return it->second.hiddenNode ;
	}
}

/**
 * @brief sets hidden domain and port for a given ssl ID
 * @param ssl_id peer to set domain and port for
 * @param domain_addr
 * @param domain_port
 * @return true on success
 */
bool p3PeerMgrIMPL::setHiddenDomainPort(const RsPeerId &ssl_id, const std::string &domain_addr, const uint16_t domain_port)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::setHiddenDomainPort()";
	std::cerr << std::endl;
#endif

	std::string domain = domain_addr;
	// trim whitespace!
	size_t pos = domain.find_last_not_of(" \t\n");
	if (std::string::npos != pos)
	{
		domain = domain.substr(0, pos + 1);
	}
	pos = domain.find_first_not_of(" \t\n");
	if (std::string::npos != pos)
	{
		domain = domain.substr(pos);
	}

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/

	if (ssl_id == AuthSSL::getAuthSSL()->OwnId())
	{
		mOwnState.hiddenNode = true;
		mOwnState.hiddenDomain = domain;
		mOwnState.hiddenPort = domain_port;
		mOwnState.hiddenType = hiddenDomainToHiddenType(domain);
#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::setHiddenDomainPort() Set own State";
		std::cerr << std::endl;
#endif
		return true;
	}

	/* check for existing */
	std::map<RsPeerId, peerState>::iterator it;
	it = mFriendList.find(ssl_id);
	if (it == mFriendList.end())
	{
#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::setHiddenDomainPort() Peer Not Found";
		std::cerr << std::endl;
#endif
		return false;
	}

	it->second.hiddenDomain = domain;
	it->second.hiddenPort = domain_port;
	it->second.hiddenNode = true;
	it->second.hiddenType = hiddenDomainToHiddenType(domain);
#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::setHiddenDomainPort() Set Peers State";
	std::cerr << std::endl;
#endif

	return true;
}

/**
 * @brief sets the proxy server address for a hidden service
 * @param type hidden service type
 * @param proxy_addr proxy address
 * @return true on success
 */
bool p3PeerMgrIMPL::setProxyServerAddress(const uint32_t type, const struct sockaddr_storage &proxy_addr)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	switch (type) {
	case RS_HIDDEN_TYPE_I2P:
		if (!sockaddr_storage_same(mProxyServerAddressI2P, proxy_addr))
		{
            IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/
			mProxyServerAddressI2P = proxy_addr;
		}
		break;
	case RS_HIDDEN_TYPE_TOR:
		if (!sockaddr_storage_same(mProxyServerAddressTor, proxy_addr))
		{
            IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/
			mProxyServerAddressTor = proxy_addr;
		}
		break;
	case RS_HIDDEN_TYPE_UNKNOWN:
	default:
#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::setProxyServerAddress() unknown hidden type " << type << " -> false";
	std::cerr << std::endl;
#endif
		return false;
	}

	return true;
}

bool p3PeerMgrIMPL::normalFriendsThroughTor()
{
	RS_STACK_MUTEX(mPeerMtx);
	return mNormalFriendsThroughTor;
}

void p3PeerMgrIMPL::setNormalFriendsThroughTor(bool enabled)
{
	RS_STACK_MUTEX(mPeerMtx);
	if (mNormalFriendsThroughTor == enabled) return;
	mNormalFriendsThroughTor = enabled;
	IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
}

bool p3PeerMgrIMPL::resetOwnExternalAddressList()
{
    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

    mOwnState.ipAddrs.mLocal.mAddrs.clear() ;
    mOwnState.ipAddrs.mExt.mAddrs.clear() ;

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/

    return true ;
}

/* Keys of the address history age limits in the configuration, and their
 * upper bound (the defaults are in p3peermgr.h). */
static const std::string kConfigKeyOwnAddressMaxAge = "OWN_ADDRESS_MAX_AGE_DAYS";
static const std::string kConfigKeyFriendAddressMaxAge = "FRIEND_ADDRESS_MAX_AGE_DAYS";
static const uint32_t kMaxAddressMaxAgeDays = 3650;

/* Removes from an address history the entries not seen for maxAge seconds
 * (0: no age limit) and, with unknownSource, the ones whose source is not
 * recorded (mSrc == 0). A node's addresses change, and the history otherwise
 * keeps (and announces) dead addresses for years when few new ones come in.
 * The entries equal to keep1 or keep2 (the node's current addresses) always
 * stay. Returns the number of entries removed. */
static int pruneAddressList( std::list<pqiIpAddress>& lst, rstime_t now,
                             rstime_t maxAge,
                             const sockaddr_storage& keep1,
                             const sockaddr_storage& keep2, bool unknownSource )
{
	int removed = 0;
	for(auto it = lst.begin(); it != lst.end();)
	{
		bool keep = sockaddr_storage_same(it->mAddr, keep1) ||
		        sockaddr_storage_same(it->mAddr, keep2);
		bool old = maxAge > 0 && it->mSeenTime + maxAge < now;

		if(!keep && (old || (unknownSource && it->mSrc == 0)))
		{
			it = lst.erase(it);
			++removed;
		}
		else ++it;
	}
	return removed;
}

/* Called by tick() and when the limits change: age only. */
bool p3PeerMgrIMPL::removeOldAddresses()
{
	rstime_t now = time(nullptr);

	/* The network manager updates our own entries only when an address
	 * changes: the ones still on an interface (with our port) are seen now,
	 * so that a node running for weeks keeps announcing them. */
	std::vector<sockaddr_storage> liveAddrs;
	getLocalAddresses(liveAddrs);

	int removed = 0;
	uint32_t ownDays, friendDays;
	{
		RS_STACK_MUTEX(mPeerMtx);

		ownDays = mOwnAddressMaxAgeDays;
		friendDays = mFriendAddressMaxAgeDays;
		const rstime_t ownMaxAge = rstime_t(ownDays)*24*3600;
		const rstime_t friendMaxAge = rstime_t(friendDays)*24*3600;

		const uint16_t ownPort = sockaddr_storage_port(mOwnState.localaddr);
		for(pqiIpAddress& entry: mOwnState.ipAddrs.mLocal.mAddrs)
		{
			if(sockaddr_storage_port(entry.mAddr) != ownPort) continue;

			for(const sockaddr_storage& live: liveAddrs)
				if(sockaddr_storage_sameip(entry.mAddr, live))
				{
					entry.mSeenTime = now;
					break;
				}
		}

		for(auto& it: mFriendList)
		{
			removed += pruneAddressList( it.second.ipAddrs.mExt.mAddrs, now,
			                             friendMaxAge, it.second.serveraddr,
			                             it.second.localaddr, false );
			removed += pruneAddressList( it.second.ipAddrs.mLocal.mAddrs, now,
			                             friendMaxAge, it.second.serveraddr,
			                             it.second.localaddr, false );
		}
		removed += pruneAddressList( mOwnState.ipAddrs.mExt.mAddrs, now,
		                             ownMaxAge, mOwnState.serveraddr,
		                             mOwnState.localaddr, false );
		removed += pruneAddressList( mOwnState.ipAddrs.mLocal.mAddrs, now,
		                             ownMaxAge, mOwnState.serveraddr,
		                             mOwnState.localaddr, false );
	}

	if(removed)
	{
		RsInfo() << __PRETTY_FUNCTION__ << " removed " << removed
		         << " address history entries (limits: own " << ownDays
		         << " days, friends " << friendDays << " days, 0 = none)"
		         << std::endl;
		IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
	}
	return removed > 0;
}

void p3PeerMgrIMPL::getAddressMaxAges(uint32_t& ownDays, uint32_t& friendDays)
{
	RS_STACK_MUTEX(mPeerMtx);
	ownDays = mOwnAddressMaxAgeDays;
	friendDays = mFriendAddressMaxAgeDays;
}

bool p3PeerMgrIMPL::setAddressMaxAges(uint32_t ownDays, uint32_t friendDays)
{
	if(ownDays > kMaxAddressMaxAgeDays || friendDays > kMaxAddressMaxAgeDays)
		return false;

	{
		RS_STACK_MUTEX(mPeerMtx);
		if( ownDays == mOwnAddressMaxAgeDays &&
		        friendDays == mFriendAddressMaxAgeDays ) return true;

		mOwnAddressMaxAgeDays = ownDays;
		mFriendAddressMaxAgeDays = friendDays;
	}

	IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
	removeOldAddresses();
	return true;
}

/* Keeps the current addresses and the entries whose source is recorded
 * (pqiIpAddress::mSrc): announced by the node itself, joined by us, given by
 * the user. The entries of unknown source go: they may be wrong and recent,
 * e.g. a UDP relay's own IP stored by an older node as this node's address.
 * Where no source is recorded yet, that leaves the current addresses only;
 * the node announces its other addresses again when it connects. */
int p3PeerMgrIMPL::cleanAddressHistory(const RsPeerId& id)
{
	rstime_t now = time(nullptr);
	int removed = 0;
	{
		RS_STACK_MUTEX(mPeerMtx);

		peerState* ps = nullptr;
		if(id == mOwnState.id) ps = &mOwnState;
		else
		{
			auto it = mFriendList.find(id);
			if(it == mFriendList.end()) return -1;
			ps = &it->second;
		}

		const rstime_t maxAge = rstime_t( id == mOwnState.id ?
		            mOwnAddressMaxAgeDays : mFriendAddressMaxAgeDays )*24*3600;

		removed += pruneAddressList( ps->ipAddrs.mExt.mAddrs, now, maxAge,
		                             ps->serveraddr, ps->localaddr, true );
		removed += pruneAddressList( ps->ipAddrs.mLocal.mAddrs, now, maxAge,
		                             ps->serveraddr, ps->localaddr, true );
	}

	if(removed) IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
	return removed;
}

int p3PeerMgrIMPL::cleanAllAddressHistories()
{
	std::list<RsPeerId> ids;
	{
		RS_STACK_MUTEX(mPeerMtx);
		ids.push_back(mOwnState.id);
		for(auto& it: mFriendList) ids.push_back(it.first);
	}

	int removed = 0;
	for(const RsPeerId& id: ids)
	{
		int n = cleanAddressHistory(id);
		if(n > 0) removed += n;
	}
	return removed;
}

bool p3PeerMgrIMPL::removeAddressFromHistory( const RsPeerId& id,
                                              const sockaddr_storage& addr )
{
	sockaddr_storage a = addr;
	sockaddr_storage_ipv6_to_ipv4(a);

	bool found = false;
	{
		RS_STACK_MUTEX(mPeerMtx);

		peerState* ps = nullptr;
		if(id == mOwnState.id) ps = &mOwnState;
		else
		{
			auto it = mFriendList.find(id);
			if(it == mFriendList.end()) return false;
			ps = &it->second;
		}

		for(std::list<pqiIpAddress>* lst: { &ps->ipAddrs.mExt.mAddrs,
		                                    &ps->ipAddrs.mLocal.mAddrs })
			for(auto it = lst->begin(); it != lst->end();)
			{
				sockaddr_storage b = it->mAddr;
				sockaddr_storage_ipv6_to_ipv4(b);
				if(sockaddr_storage_same(a, b))
				{
					it = lst->erase(it);
					found = true;
				}
				else ++it;
			}

		/* A friend's current address goes with it: the user removes it
		 * because it is wrong. Ours is set again by the network manager. */
		if(found && id != mOwnState.id)
		{
			sockaddr_storage s = ps->serveraddr;
			sockaddr_storage_ipv6_to_ipv4(s);
			if(sockaddr_storage_same(a, s)) sockaddr_storage_clear(ps->serveraddr);

			sockaddr_storage l = ps->localaddr;
			sockaddr_storage_ipv6_to_ipv4(l);
			if(sockaddr_storage_same(a, l)) sockaddr_storage_clear(ps->localaddr);
		}
	}

	if(found) IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
	return found;
}

/**
 * @brief returs proxy server status for a hidden service proxy
 * @param type hidden service type
 * @param proxy_status
 * @return true on success
 */
bool p3PeerMgrIMPL::getProxyServerStatus(const uint32_t type, uint32_t& proxy_status)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	switch (type) {
	case RS_HIDDEN_TYPE_I2P:
		proxy_status = mProxyServerStatusI2P;
		break;
	case RS_HIDDEN_TYPE_TOR:
		proxy_status = mProxyServerStatusTor;
		break;
	case RS_HIDDEN_TYPE_UNKNOWN:
	default:
#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::getProxyServerStatus() unknown hidden type " << type << " -> false";
	std::cerr << std::endl;
#endif
		return false;
	}

	return true;
}

/**
 * @brief returs proxy server address for a hidden service proxy
 * @param type hidden service type
 * @param proxy_addr
 * @return true on success
 */
bool p3PeerMgrIMPL::getProxyServerAddress(const uint32_t type, struct sockaddr_storage &proxy_addr)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	switch (type) {
	case RS_HIDDEN_TYPE_I2P:
		proxy_addr = mProxyServerAddressI2P;
		break;
	case RS_HIDDEN_TYPE_TOR:
		proxy_addr = mProxyServerAddressTor;
		break;
	case RS_HIDDEN_TYPE_UNKNOWN:
	default:
#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::getProxyServerAddress() unknown hidden type " << type << " -> false";
	std::cerr << std::endl;
#endif
		return false;
	}
	return true;
}

/**
 * @brief looks up the proxy address and domain/port that have to be used when connecting to a peer
 * @param ssl_id peer to connect to
 * @param proxy_addr proxy address to be used
 * @param domain_addr domain to connect to
 * @param domain_port port to connect to
 * @return true on success
 */
bool p3PeerMgrIMPL::getProxyAddress(const RsPeerId &ssl_id, struct sockaddr_storage &proxy_addr, std::string &domain_addr, uint16_t &domain_port)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	/* check for existing */
	std::map<RsPeerId, peerState>::iterator it;
	it = mFriendList.find(ssl_id);
	if (it == mFriendList.end())
	{
		return false;
	}

	if (!it->second.hiddenNode)
	{
		return false;
	}

	domain_addr = it->second.hiddenDomain;
	domain_port = it->second.hiddenPort;

	switch (it->second.hiddenType) {
	case RS_HIDDEN_TYPE_I2P:
		proxy_addr = mProxyServerAddressI2P;
		break;
	case RS_HIDDEN_TYPE_TOR:
		proxy_addr = mProxyServerAddressTor;
		break;
	case RS_HIDDEN_TYPE_UNKNOWN:
	default:
#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::getProxyAddress() no valid hidden type (" << it->second.hiddenType << ") for peer id " << ssl_id << " -> false";
	std::cerr << std::endl;
#endif
		return false;
	}
	return true;
}

// Placeholder until we implement this functionality.
uint32_t p3PeerMgrIMPL::getConnectionType(const RsPeerId &/*sslId*/)
{
	return RS_NET_CONN_TYPE_FRIEND;
}

int p3PeerMgrIMPL::getFriendCount(bool ssl, bool online)
{
	if (online) {
		// count only online id's, as the user is shown them (p3Peers only)
		std::list<RsPeerId> onlineIds;
		mLinkMgr->getShownOnlineList(onlineIds);

		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		std::set<RsPgpId> gpgIds;
		int count = 0;

		std::map<RsPeerId, peerState>::iterator it;
		for(it = mFriendList.begin(); it != mFriendList.end(); ++it) {
			if (online && std::find(onlineIds.begin(), onlineIds.end(), it->first) == onlineIds.end()) {
				continue;
			}
			if (ssl) {
				// count ssl id's only
				count++;
			} else {
				// count unique gpg id's
				gpgIds.insert(it->second.gpg_id);
			}
		}

		return ssl ? count : gpgIds.size();
	}

	if (ssl) {
		// count all ssl id's
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/
		return mFriendList.size();
	}

	// count all gpg id's: the accepted keys, and the gpg id's of the friend
	// nodes, which the online count above counts. A node added by short invite
	// comes with its gpg id only, its key reaches the keyring later through
	// discovery. Our own gpg id comes in when we have more than one location.
	std::list<RsPgpId> acceptedIds;
	AuthPGP::getPgpAcceptedList(acceptedIds);

	std::set<RsPgpId> gpgIds(acceptedIds.begin(), acceptedIds.end());
	{
		RS_STACK_MUTEX(mPeerMtx);
		for(const auto& it: mFriendList)
			gpgIds.insert(it.second.gpg_id);
	}

	return gpgIds.size();
}

bool p3PeerMgrIMPL::getFriendNetStatus(const RsPeerId &id, peerState &state)
{
	RS_STACK_MUTEX(mPeerMtx);

	/* check for existing */
	std::map<RsPeerId, peerState>::iterator it;
	it = mFriendList.find(id);
	if (it == mFriendList.end()) return false;

	state = it->second;
	return true;
}


int p3PeerMgrIMPL::getConnectAddresses(
        const RsPeerId &id, sockaddr_storage &lAddr, sockaddr_storage &eAddr,
                    pqiIpAddrSet &histAddrs, std::string &dyndns )
{

	RS_STACK_MUTEX(mPeerMtx);

	/* check for existing */
	std::map<RsPeerId, peerState>::iterator it;
	it = mFriendList.find(id);
	if (it == mFriendList.end())
	{
		/* ERROR */
		std::cerr << "p3PeerMgrIMPL::getConnectAddresses() ERROR unknown Peer";
		std::cerr << std::endl;
		return 0;
	}

	lAddr = it->second.localaddr;
	eAddr = it->second.serveraddr;
	histAddrs = it->second.ipAddrs;
	dyndns = it->second.dyndns;

	return 1;
}



bool    p3PeerMgrIMPL::haveOnceConnected()
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	/* check for existing */
	for(auto it = mFriendList.begin(); it != mFriendList.end(); ++it)
	{
		if (it->second.lastcontact > 0)
		{
#ifdef PEER_DEBUG
 			std::cerr << "p3PeerMgrIMPL::haveOnceConnected() lastcontact: ";
			std::cerr << time(NULL) - it->second.lastcontact << " for id: " << it->first;
			std::cerr << std::endl;
#endif

			return true;
		}
	}

#ifdef PEER_DEBUG
 	std::cerr << "p3PeerMgrIMPL::haveOnceConnected() all Last Contacts = 0";
	std::cerr << std::endl;
#endif

	return false;
}


bool p3PeerMgrIMPL::notifyPgpKeyReceived(const RsPgpId& pgp_id)
{
    bool changed = false;

    {
        RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        for(auto it(mFriendList.begin());it!=mFriendList.end();++it)
        {
            if(it->second.gpg_id == pgp_id && it->second.skip_pgp_signature_validation)
            {
                std::cerr << "(WW) notification that full key " << pgp_id << " is available. Reseting short invite flag for peer " << it->first << std::endl;
                it->second.skip_pgp_signature_validation = false;

                changed = true;
            }
        }
    }

    if(changed)
    {
        // The user already accepted this friend. The key can come from someone else than
        // the friend itself, in which case nobody else accepts it.
        AuthPGP::AllowConnection(pgp_id, true);

        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
    }

    return true;
}

/*******************************************************************/
/*******************************************************************/

bool p3PeerMgrIMPL::addFriend(const RsPeerId& input_id, const RsPgpId& input_gpg_id, uint32_t netMode, uint16_t vs_disc, uint16_t vs_dht, rstime_t lastContact,ServicePermissionFlags service_flags)
{
	bool notifyLinkMgr = false;
	RsPeerId id = input_id ;
	RsPgpId gpg_id = input_gpg_id ;

#ifdef PEER_DEBUG_LOG
	rslog(RSL_WARNING, p3peermgrzone, "p3PeerMgr::addFriend() id: " + id.toStdString());
#endif
	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/


		if (id == AuthSSL::getAuthSSL()->OwnId())
		{
			RsErr() << "p3PeerMgrIMPL::addFriend() cannot add own id as a friend. That's a bug!" << std::endl;
			/* (1) already exists */
			return false;
		}
		/* so four possibilities
		 * (1) already exists as friend -> do nothing.
		 * (2) is in others list -> move over.
		 * (3) is non-existant -> create new one.
		 */

#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::addFriend() " << id << "; gpg_id : " << gpg_id << std::endl;
#endif

		std::map<RsPeerId, peerState>::iterator it;
		if (mFriendList.end() != (it=mFriendList.find(id)))
		{
            // The friend may already be here, including with a short invite (meaning the PGP key is unknown).

			if(it->second.gpg_id != input_gpg_id)// already exists as a friend with a different PGP id!!
            {
                RsErr() << "Trying to add SSL id (" << id << ") that is already a friend with existing PGP key (" << it->second.gpg_id << ") but using a different PGP key (" << input_gpg_id << "). This is a bug!" << std::endl;
                return false;
            }
            else
				return true; /* (1) already exists */
		}

        // check that the PGP key is known

        if(!AuthPGP::isPGPId(gpg_id))
        {
			RsErr() << "Trying to add SSL id (" << id << ") to be validated with unknown PGP key (" << gpg_id << ". This is a bug!" << std::endl;
			return false;
        }

		//Authentication is now tested at connection time, we don't store the ssl cert anymore
		//
        if (!AuthPGP::isPGPAccepted(gpg_id) &&  gpg_id != AuthPGP::getPgpOwnId())
		{
#ifdef PEER_DEBUG
			std::cerr << "p3PeerMgrIMPL::addFriend() gpg is not accepted" << std::endl;
#endif
			/* no auth */
			return false;
		}

        // after that, we know that we have the key, because AuthGPG wouldn't answer yes for a key it doesn't know.

		/* check if it is in others */
//		if (mOthersList.end() != (it = mOthersList.find(id)))
//		{
//			/* (2) in mOthersList -> move over */
//#ifdef PEER_DEBUG
//			std::cerr << "p3PeerMgrIMPL::addFriend() Move from Others" << std::endl;
//#endif
//			if(!it->second.gpg_id.isNull() && it->second.gpg_id != input_gpg_id)// already exists as a friend with a different PGP id!!
//                RsErr() << "Trying to add SSL id (" << id << ") that is already known (but not friend) with existing PGP key (" << it->second.gpg_id
//                        << ") but using a different PGP key (" << input_gpg_id << "). This looks like a bug! The friend will be added again with the new PGP key ID." << std::endl;
//
//			mFriendList[id] = it->second;
//			mOthersList.erase(it);
//
//			it = mFriendList.find(id);
//
//			/* setup connectivity parameters */
//			it->second.vs_disc = vs_disc;
//			it->second.vs_dht = vs_dht;
//
//			it->second.netMode  = netMode;
//			it->second.lastcontact = lastContact;
//
//			it->second.gpg_id = input_gpg_id;
//			it->second.skip_pgp_signature_validation = false;
//
//			mStatusChanged = true;
//
//			notifyLinkMgr = true;
//
//			IndicateConfigChanged(); /**** INDICATE MSG CONFIG CHANGED! *****/
//		}
//		else

#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::addFriend() Creating New Entry" << std::endl;
#endif

		/* create a new entry */
		peerState pstate;

		pstate.id = id;
		pstate.gpg_id = gpg_id;
        pstate.name = AuthPGP::getPgpName(gpg_id);

		pstate.vs_disc = vs_disc;
		pstate.vs_dht = vs_dht;
		pstate.netMode = netMode;
		pstate.lastcontact = lastContact;

		pstate.gpg_id = input_gpg_id;
		pstate.skip_pgp_signature_validation = false;

		/* addr & timestamps -> auto cleared */

		mFriendList[id] = pstate;

		mStatusChanged = true;

		notifyLinkMgr = true;

        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_NOW); /**** INDICATE MSG CONFIG CHANGED! *****/
	}

	if (notifyLinkMgr)
	{
		mLinkMgr->addFriend(id, vs_dht != RS_VS_DHT_OFF);
		callBackNewFriend(id);
	}

	{
		RS_STACK_MUTEX(mPeerMtx);
		auto it = mFriendsPermissionFlags.find(gpg_id);
		if(it != mFriendsPermissionFlags.end())
		{
			service_flags &= it->second; // Always reduce the permissions for existing friends.
		}
	}
#ifdef RS_CHATSERVER //Defined by chatserver
	setServicePermissionFlags(gpg_id,RS_NODE_PERM_NONE) ;
#else
	setServicePermissionFlags(gpg_id,service_flags) ;
#endif

#ifdef PEER_DEBUG
	printPeerLists(std::cerr);
	mLinkMgr->printPeerLists(std::cerr);
#endif

	return true;
}


bool p3PeerMgrIMPL::addSslOnlyFriend( const RsPeerId& sslId, const RsPgpId& pgp_id, const RsPeerDetails& dt )
{
	constexpr auto fname = __PRETTY_FUNCTION__;
	const auto failure = [&](const std::string& err)
	{
		RsErr() << fname << " " << err << std::endl;
		return false;
	};

	if(sslId.isNull())
		return failure("Cannot add a null ID as SSL-only friend");

	if(pgp_id.isNull())
		return failure( " Cannot add as SSL-only friend a peer with null PGP");

	if(sslId == getOwnId())
		return failure( "Cannot add yourself as SSL-only friend id:" +
		                sslId.toStdString() );

	bool alreadySslFriend = false;
	peerState pstate;

	{ RS_STACK_MUTEX(mPeerMtx);
		auto it = mFriendList.find(sslId);
		if( it != mFriendList.end() )
		{
			alreadySslFriend = true;

			/* If it is already friend override pstate so we don't loose already
			 * known information about the peer, in particular overriding
			 * pstate.skip_pgp_signature_validation is important for security.
			 */
			pstate = it->second;
		}
	} // RS_STACK_MUTEX(mPeerMtx);

	/* If it is already friend check if PGP id of the invite matches with the
	 * PGP id we already know, to avoid nasty tricks with malevolently forged
	 * short invites.*/
	if(alreadySslFriend && pstate.gpg_id != pgp_id)
		return failure( "Cannot SSL-only friend for a pre-existing friend with "
		                "mismatching PGP-id known: " +
		                pstate.gpg_id.toStdString() + " new: " +
		                pgp_id.toStdString() );

	/* It is very important to be expecially carefull setting
	 * pstate.skip_pgp_signature_validation to true because this effectively
	 * disables PGP signature verification on connection attempt.
	 * This check in particular avoid someone attempting to trick the user into
	 * accepting as SSL-only friend a malevolently forged short invite, with the
	 * PGP id of an already known friend but the SSL-id of a location generated
	 * by the attacker which doesn't have access to the legitimate PGP
	 * certificate.
	 * In that case being pstate.skip_pgp_signature_validation false on
	 * connection attempt the PGP signaure verification would fail and the
	 * connection closed.
	 * Instead if pstate.skip_pgp_signature_validation would have been
	 * superficially set to true the PGP signature verification would have been
	 * skipped and the attacker connection would be accepted.
	 * If the PGP key is available add it as full friend. */
    if(AuthPGP::isPgpPubKeyAvailable(pgp_id))
        AuthPGP::AllowConnection(pgp_id, true);
	else
		pstate.skip_pgp_signature_validation = true;

	pstate.gpg_id = pgp_id;
	pstate.id = sslId;

	/* Like addFriend() (p3Peers passes "now"), stamp a new friend with the time
	 * it was added. Otherwise lastcontact stays 0 until the first successful
	 * connection and the GUI shows 1970-01-01 as "last contact". */
	if(!alreadySslFriend) pstate.lastcontact = time(nullptr);

	/* At this point if we got info about the peer just update with the new
	 * values. */
	if(!dt.name.empty())     pstate.name = dt.name;
	if(!dt.fpr.isNull() && PGPHandler::pgpIdFromFingerprint(dt.fpr) == pgp_id)
		pstate.fpr = dt.fpr;
	if(!dt.dyndns.empty())
	{
		pstate.dyndns = dt.dyndns;
		if(dt.extPort)
		{
			/* If there is no IPv4 address available yet add a placeholder to
			 * not loose the port, because the address is invalid. */
			if(!sockaddr_storage_isValidNet(pstate.serveraddr))
				sockaddr_storage_inet_pton(pstate.serveraddr, "192.0.2.0");
			sockaddr_storage_setport(pstate.serveraddr, dt.extPort);
		}
	}
	pstate.hiddenNode = dt.isHiddenNode;
	if(dt.isHiddenNode) pstate.netMode = RS_NET_MODE_HIDDEN; // its hidden address is saved with this mode only
	if(!dt.hiddenNodeAddress.empty())
		pstate.hiddenDomain = dt.hiddenNodeAddress;
	if(dt.hiddenNodePort)    pstate.hiddenPort = dt.hiddenNodePort;
	if(dt.hiddenType)        pstate.hiddenType = dt.hiddenType;
	if(!dt.location.empty()) pstate.location = dt.location;

	{ RS_STACK_MUTEX(mPeerMtx);
		mFriendList[sslId] = pstate;
		mStatusChanged = true;

		/* Establish default (empty) service permissions for this PGP id if none
		 * exist yet. This is essential: addSslOnlyFriend() is the entry point
		 * used by short invites (webui, mobile, QR code...) and, unlike
		 * addFriend(), it would otherwise leave mFriendsPermissionFlags without
		 * an entry for this friend. Later on, loadList calls addFriend() with
		 * the RS_NODE_PERM_ALL "keep the existing flags" mask,
		 * relying on the per-friend entry to reduce it (service_flags &= entry).
		 * With no entry that mask is written verbatim, silently granting the peer
		 * DIRECT_DL | ALLOW_PUSH | REQUIRE_WL. Registering RS_NODE_PERM_NONE here
		 * makes the mask a no-op and matches the default of GUI-added friends. */
		if(mFriendsPermissionFlags.find(pgp_id) == mFriendsPermissionFlags.end())
			mFriendsPermissionFlags[pgp_id] = RS_NODE_PERM_NONE;
	} // RS_STACK_MUTEX(mPeerMtx);

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	mLinkMgr->addFriend(sslId, pstate.vs_dht != RS_VS_DHT_OFF && !pstate.hiddenNode);

	/* To update IP addresses is much more confortable to use locators, beside
	 * of the easy to use another benefit is that this way we don't loose
	 * previously known IP addresses */
	if(!dt.isHiddenNode)
	{
		for(const std::string& ipStr : dt.ipAddressList)
			addPeerLocator(sslId, RsUrl(ipStr));

		if(dt.extPort && !dt.extAddr.empty())
		{
			RsUrl locator;
			locator.setScheme("ipv4").setHost(dt.extAddr)
			       .setPort(dt.extPort);
			addPeerLocator(sslId, locator);
		}

		if(dt.localPort && !dt.localAddr.empty())
		{
			RsUrl locator;
			locator.setScheme("ipv4").setHost(dt.localAddr)
			       .setPort(dt.localPort);
			addPeerLocator(sslId, locator);
		}

		callBackNewFriend(sslId);
	}

	return true;
}

void p3PeerMgrIMPL::callBackNewFriend(const RsPeerId& sslId)
{
	sockaddr_storage addr;
	if(!AuthSSL::instance().takeRefusedCallerAddress(sslId, addr)) return;

	RsInfo() << __PRETTY_FUNCTION__ << " calling back new friend " << sslId
	         << " at " << addr << std::endl;
	mLinkMgr->tryConnectTCP(sslId, addr);
}

bool p3PeerMgrIMPL::removeFriend(const RsPgpId &id)
{
#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::removeFriend() for id : " << id << std::endl;
	std::cerr << "p3PeerMgrIMPL::removeFriend() mFriendList.size() : " << mFriendList.size() << std::endl;
#endif

        rslog(RSL_WARNING, p3peermgrzone, "p3PeerMgr::removeFriend() id: " + id.toStdString());

	std::list<RsPeerId> sslid_toRemove; // This is a list of SSLIds.
	rsPeers->getAssociatedSSLIds(id,sslid_toRemove) ;

	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		/* move to othersList */
        //bool success = false;
		std::map<RsPeerId, peerState>::iterator it;
		//remove ssl and gpg_ids
		for(it = mFriendList.begin(); it != mFriendList.end(); ++it)
		{
			if (find(sslid_toRemove.begin(),sslid_toRemove.end(),it->second.id) != sslid_toRemove.end())
			{
#ifdef PEER_DEBUG
				std::cerr << "p3PeerMgrIMPL::removeFriend() friend found in the list." << id << std::endl;
#endif
				peerState peer = it->second;

				sslid_toRemove.push_back(it->second.id);

				//mOthersList[it->second.id] = peer;
				mStatusChanged = true;

				//success = true;
			}
		}

		for(std::list<RsPeerId>::iterator rit = sslid_toRemove.begin(); rit != sslid_toRemove.end(); ++rit)
			if (mFriendList.end() != (it = mFriendList.find(*rit)))
				mFriendList.erase(it);

		std::map<RsPgpId,ServicePermissionFlags>::iterator it2 = mFriendsPermissionFlags.find(id) ;

		if(it2 != mFriendsPermissionFlags.end())
			mFriendsPermissionFlags.erase(it2);

#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::removeFriend() new mFriendList.size() : " << mFriendList.size() << std::endl;
#endif
	}

	std::list<RsPeerId>::iterator rit;
	for(rit = sslid_toRemove.begin(); rit != sslid_toRemove.end(); ++rit)
	{
		mLinkMgr->removeFriend(*rit);
	}

	/* remove id from all groups */

	std::list<RsPgpId> ids ;
	ids.push_back(id) ;
    assignPeersToGroup(RsNodeGroupId(), ids, false);

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_NOW); /**** INDICATE MSG CONFIG CHANGED! *****/

#ifdef PEER_DEBUG
	printPeerLists(std::cerr);
	mLinkMgr->printPeerLists(std::cerr);
#endif

        return !sslid_toRemove.empty();
}
bool p3PeerMgrIMPL::removeFriend(const RsPeerId &id, bool removePgpId)
{

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::removeFriend() for id : " << id << std::endl;
	std::cerr << "p3PeerMgrIMPL::removeFriend() mFriendList.size() : " << mFriendList.size() << std::endl;
#endif

        rslog(RSL_WARNING, p3peermgrzone, "p3PeerMgr::removeFriend() id: " + id.toStdString());

	std::list<RsPeerId> sslid_toRemove; // This is a list of SSLIds.
	std::list<RsPgpId> pgpid_toRemove; // This is a list of SSLIds.

	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		/* move to othersList */
		//bool success = false;
		std::map<RsPeerId, peerState>::iterator it;
		//remove ssl and gpg_ids
		for(it = mFriendList.begin(); it != mFriendList.end(); ++it)
		{
			if (it->second.id == id)
			{
#ifdef PEER_DEBUG
				std::cerr << "p3PeerMgrIMPL::removeFriend() friend found in the list." << id << std::endl;
#endif
				peerState peer = it->second;

				sslid_toRemove.push_back(it->second.id);
				if(removePgpId)
					pgpid_toRemove.push_back(it->second.gpg_id);

				//mOthersList[id] = peer;
				mStatusChanged = true;

				//success = true;
			}
		}

		for(std::list<RsPeerId>::iterator rit = sslid_toRemove.begin(); rit != sslid_toRemove.end(); ++rit)
			if (mFriendList.end() != (it = mFriendList.find(*rit)))
				mFriendList.erase(it);

		std::map<RsPgpId,ServicePermissionFlags>::iterator it2 ;

		for(std::list<RsPgpId>::iterator rit = pgpid_toRemove.begin(); rit != pgpid_toRemove.end(); ++rit)
			if (mFriendsPermissionFlags.end() != (it2 = mFriendsPermissionFlags.find(*rit)))
				mFriendsPermissionFlags.erase(it2);

#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::removeFriend() new mFriendList.size() : " << mFriendList.size() << std::endl;
#endif
	}

	std::list<RsPeerId>::iterator rit;
	for(rit = sslid_toRemove.begin(); rit != sslid_toRemove.end(); ++rit)
	{
		mLinkMgr->removeFriend(*rit);
	}

	/* remove id from all groups */

    assignPeersToGroup(RsNodeGroupId(), pgpid_toRemove, false);

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_NOW); /**** INDICATE MSG CONFIG CHANGED! *****/

#ifdef PEER_DEBUG
	printPeerLists(std::cerr);
	mLinkMgr->printPeerLists(std::cerr);
#endif

        return !sslid_toRemove.empty();
}


void p3PeerMgrIMPL::printPeerLists(std::ostream &out)
{
	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		out << "p3PeerMgrIMPL::printPeerLists() Friend List";
		out << std::endl;


		std::map<RsPeerId, peerState>::iterator it;
		for(it = mFriendList.begin(); it != mFriendList.end(); ++it)
		{
			out << "\t SSL ID: " << it->second.id;
			out << "\t GPG ID: " << it->second.gpg_id;
			out << std::endl;
		}

//		out << "p3PeerMgrIMPL::printPeerLists() Others List";
//		out << std::endl;
//		for(it = mOthersList.begin(); it != mOthersList.end(); ++it)
//		{
//			out << "\t SSL ID: " << it->second.id;
//			out << "\t GPG ID: " << it->second.gpg_id;
//			out << std::endl;
//		}
	}

	return;
}



/*******************************************************************/
/*******************************************************************/


/**********************************************************************
 **********************************************************************
 ******************** External Setup **********************************
 **********************************************************************
 **********************************************************************/


/* This function should only be called from NetMgr,
 * as it doesn't call back to there.
 */

bool p3PeerMgrIMPL::UpdateOwnAddress( const sockaddr_storage& pLocalAddr,
                                      const sockaddr_storage& pExtAddr )
{
	sockaddr_storage localAddr;
	sockaddr_storage_copy(pLocalAddr, localAddr);
	sockaddr_storage_ipv6_to_ipv4(localAddr);

	sockaddr_storage extAddr;
	sockaddr_storage_copy(pExtAddr, extAddr);
	sockaddr_storage_ipv6_to_ipv4(extAddr);

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::UpdateOwnAddress("
	          << sockaddr_storage_tostring(localAddr) << ", "
	          << sockaddr_storage_tostring(extAddr) << ")" << std::endl;
#endif

	if( rsBanList &&
	         !rsBanList->isAddressAccepted(localAddr,
	                                       RSBANLIST_CHECKING_FLAGS_BLACKLIST) )
	{
		std::cerr << "(SS) Trying to set own IP to a banned IP "
		          << sockaddr_storage_iptostring(localAddr) << ". This probably"
		          << "means that a friend in under traffic re-routing attack."
		          << std::endl;
		return false;
	}

	pqiIpAddrSet probeBefore;
	{
		RS_STACK_MUTEX(mPeerMtx);
		if(addrProbe()) probeBefore = mOwnState.ipAddrs;

		//update ip address list
		pqiIpAddress ipAddressTimed;
		sockaddr_storage_copy(localAddr, ipAddressTimed.mAddr);
		ipAddressTimed.mSeenTime = time(NULL);
		ipAddressTimed.mSrc = RS_ADDR_SRC_SELF;
		mOwnState.ipAddrs.updateLocalAddrs(ipAddressTimed);

		if(!mOwnState.hiddenNode)
		{
			/* Workaround to spread multiple local ip addresses when presents.
			 * This is needed because RS wrongly assumes that there is just one
			 * active local ip address at time. */
			std::vector<sockaddr_storage> addrs;
			if(getLocalAddresses(addrs))
			{
				/* To work around MAX_ADDRESS_LIST_SIZE addresses limitation,
				 *  let's shuffle the list of local addresses in the hope that
				 *  with enough time every local address is advertised to
				 *  trusted nodes so they may try to connect to all of them
				 *  including the most convenient if a local connection exists.
				 */
				auto seed = std::chrono::system_clock::now().
				        time_since_epoch().count();
				std::shuffle( addrs.begin(), addrs.end(),
				              std::default_random_engine(seed) );

				for (auto it = addrs.begin(); it!=addrs.end(); ++it)
				{
					sockaddr_storage& addr(*it);
					if( sockaddr_storage_isValidNet(addr) &&
					    !sockaddr_storage_isLoopbackNet(addr) &&
					    /* Avoid IPv6 link local addresses as we don't have
						 * implemented the logic needed to handle sin6_scope_id.
						 * To properly handle sin6_scope_id it would probably
						 * require deep reenginering of the RetroShare
						 * networking stack */
					    !sockaddr_storage_ipv6_isLinkLocalNet(addr) )
					{
						sockaddr_storage_ipv6_to_ipv4(addr);
						pqiIpAddress pqiIp;
						sockaddr_storage_clear(pqiIp.mAddr);
						pqiIp.mAddr.ss_family = addr.ss_family;
						sockaddr_storage_copyip(pqiIp.mAddr, addr);
						sockaddr_storage_setport(
						            pqiIp.mAddr,
						            sockaddr_storage_port(localAddr) );
						pqiIp.mSeenTime = time(nullptr);
						pqiIp.mSrc = RS_ADDR_SRC_SELF;
						mOwnState.ipAddrs.updateLocalAddrs(pqiIp);
					}
				}
			}
		}

		sockaddr_storage_copy(localAddr, mOwnState.localaddr);
    }


	{
		RS_STACK_MUTEX(mPeerMtx);

		//update ip address list
		pqiIpAddress ipAddressTimed;
		sockaddr_storage_copy(extAddr, ipAddressTimed.mAddr);
		ipAddressTimed.mSeenTime = time(NULL);
		ipAddressTimed.mSrc = RS_ADDR_SRC_SELF;
		mOwnState.ipAddrs.updateExtAddrs(ipAddressTimed);

        /* Attempted Fix to MANUAL FORWARD Mode....
         * don't update the server address - if we are in this mode
         *
         * It is okay - if they get it wrong, as we put the address in the address list anyway.
         * This should keep people happy, and allow for misconfiguration!
         */

        if (mOwnState.netMode & RS_NET_MODE_TRY_EXT)
        {
            /**** THIS CASE SHOULD NOT BE TRIGGERED ****/
            std::cerr << "p3PeerMgrIMPL::UpdateOwnAddress() Disabling Update of Server Port ";
            std::cerr << " as MANUAL FORWARD Mode (ERROR - SHOULD NOT BE TRIGGERED: TRY_EXT_MODE)";
            std::cerr << std::endl;
            std::cerr << "Address is Now: ";
            std::cerr << sockaddr_storage_tostring(mOwnState.serveraddr);
            std::cerr << std::endl;
        }
        else if (mOwnState.netMode & RS_NET_MODE_EXT)
		{
			sockaddr_storage_copyip(mOwnState.serveraddr, extAddr);

            std::cerr << "p3PeerMgrIMPL::UpdateOwnAddress() Disabling Update of Server Port ";
            std::cerr << " as MANUAL FORWARD Mode";
            std::cerr << std::endl;
            std::cerr << "Address is Now: ";
            std::cerr << sockaddr_storage_tostring(mOwnState.serveraddr);
            std::cerr << std::endl;
        }
        else
		{
			sockaddr_storage_copy(extAddr, mOwnState.serveraddr);
        }
    }

	if(addrProbe())
	{
		RS_STACK_MUTEX(mPeerMtx);
		addrProbeLogNew( mOwnState.id, probeBefore,
		                 mOwnState.ipAddrs, addrProbeWay("own address") );
	}

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS); /**** INDICATE MSG CONFIG CHANGED! *****/
    mLinkMgr->setLocalAddress(localAddr);

    return true;
}


bool p3PeerMgrIMPL::addPeerLocator(const RsPeerId &sslId, const RsUrl& locator)
{
	std::string host(locator.host());
	pqiIpAddress ip;
	if(!locator.hasPort() || host.empty() ||
	   !sockaddr_storage_inet_pton(ip.mAddr, host) ||
	   !sockaddr_storage_setport(ip.mAddr, locator.port())) return false;
	ip.mSeenTime = time(NULL);
	ip.mSrc = RS_ADDR_SRC_USER;

	bool changed = false;

	if (sslId == AuthSSL::getAuthSSL()->OwnId())
	{
		RS_STACK_MUTEX(mPeerMtx);
		pqiIpAddrSet before;
		if(addrProbe()) before = mOwnState.ipAddrs;
		changed = mOwnState.ipAddrs.updateLocalAddrs(ip);
		addrProbeLogNew(sslId, before, mOwnState.ipAddrs, addrProbeWay("locator"));
	}
	else
	{
		RS_STACK_MUTEX(mPeerMtx);
		auto it =  mFriendList.find(sslId);
		if (it == mFriendList.end())
		{
#ifdef PEER_DEBUG
				std::cerr << __PRETTY_FUNCTION__ << "cannot add address " << "info, peer id: " << sslId << " not found in list" << std::endl;
#endif
				return false;
		}

		pqiIpAddrSet before;
		if(addrProbe()) before = it->second.ipAddrs;
		changed = it->second.ipAddrs.updateLocalAddrs(ip);
		addrProbeLogNew(sslId, before, it->second.ipAddrs, addrProbeWay("locator"));
	}

	if (changed)
	{
#ifdef PEER_DEBUG
		std::cerr << __PRETTY_FUNCTION__ << " Added locator: "
		          << locator.toString() << std::endl;
#endif
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
	}
	return changed;
}

bool p3PeerMgrIMPL::setLocalAddress( const RsPeerId &id,
                                     const sockaddr_storage &addr )
{
	bool changed = false;

	if (id == AuthSSL::getAuthSSL()->OwnId())
	{
		{
			RS_STACK_MUTEX(mPeerMtx);
			if (!sockaddr_storage_same(mOwnState.localaddr, addr))
			{
				mOwnState.localaddr = addr;
				changed = true;
			}
		}

		if (changed)
		{
            IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/

			mNetMgr->setLocalAddress(addr);
			mLinkMgr->setLocalAddress(addr);
		}
		return changed;
	}

	RS_STACK_MUTEX(mPeerMtx);
	/* check if it is a friend */
	std::map<RsPeerId, peerState>::iterator it;
	if (mFriendList.end() == (it = mFriendList.find(id)))
	{
            std::cerr << "(EE) p3PeerMgrIMPL::setLocalAddress() cannot add addres " << "info : peer id not found in friend list  id: " << id << std::endl;
			return false;
	}

	/* "it" points to peer */
	if (!sockaddr_storage_same(it->second.localaddr, addr))
	{
		it->second.localaddr = addr;
		changed = true;
	}

#if 0
	//update ip address list
	IpAddressTimed ipAddressTimed;
	ipAddressTimed.ipAddr = addr;
	ipAddressTimed.seenTime = time(NULL);
	it->second.updateIpAddressList(ipAddressTimed);
#endif

    if (changed) IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
	return changed;
}

bool p3PeerMgrIMPL::setExtAddress( const RsPeerId &id,
                                   const sockaddr_storage &addr )
{
	bool changed = false;
	uint32_t check_res = 0;

	if(rsBanList && !rsBanList->isAddressAccepted(
	            addr, RSBANLIST_CHECKING_FLAGS_BLACKLIST, check_res ))
	{
		RsErr() << __PRETTY_FUNCTION__ << " trying to set external contact "
		        << "address for peer: " << id << " to a banned address " << addr
		        << std::endl;
		return false;
	}

	if (id == AuthSSL::getAuthSSL()->OwnId())
	{
		{
			RS_STACK_MUTEX(mPeerMtx);
			if (!sockaddr_storage_same(mOwnState.serveraddr, addr))
			{
				mOwnState.serveraddr = addr;
				changed = true;
            }
		}

		mNetMgr->setExtAddress(addr);

		return changed;
	}

	RS_STACK_MUTEX(mPeerMtx);
	/* check if it is a friend */
	std::map<RsPeerId, peerState>::iterator it;
	if (mFriendList.end() == (it = mFriendList.find(id)))
	{
            std::cerr << "(EE) p3PeerMgrIMPL::setExtAddress() cannot add addres " << "info : peer id not found in friend list  id: " << id << std::endl;
			return false;
	}

	/* "it" points to peer */
	if (!sockaddr_storage_same(it->second.serveraddr, addr))
    {
		it->second.serveraddr = addr;
		changed = true;
	}

#if 0
	//update ip address list
	IpAddressTimed ipAddressTimed;
	ipAddressTimed.ipAddr = addr;
	ipAddressTimed.seenTime = time(NULL);
	it->second.updateIpAddressList(ipAddressTimed);
#endif

	if (changed) {
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS); /**** INDICATE MSG CONFIG CHANGED! *****/
	}

	return changed;
}


bool p3PeerMgrIMPL::setDynDNS(const RsPeerId &id, const std::string &dyndns)
{
    bool changed = false;

    if (id == AuthSSL::getAuthSSL()->OwnId())
    {
        RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        if (mOwnState.dyndns.compare(dyndns) != 0) {
            mOwnState.dyndns = dyndns;
            IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/
            changed = true;

            if(rsEvents)
            {
                auto ev = std::make_shared<RsNetworkEvent>();
                ev->mNetworkEventCode = RsNetworkEventCode::EXTERNAL_IP_UPDATED;
                ev->mDNS = dyndns;
                rsEvents->postEvent(ev);
            }

        }
        return changed;
    }

    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/
    /* check if it is a friend */
    std::map<RsPeerId, peerState>::iterator it;
    if (mFriendList.end() == (it = mFriendList.find(id)))
    {
#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::setDynDNS() cannot add dyn dns info : peer id not found in friend list  id: " << id << std::endl;
#endif
		return false;
    }

    /* "it" points to peer */
    if (it->second.dyndns.compare(dyndns) != 0) {
        it->second.dyndns = dyndns;
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/
        changed = true;
    }

    return changed;
}

namespace pqi {

struct ZeroedInt
{
    ZeroedInt() { n=0 ;}
    int n ;
};

}

bool p3PeerMgrIMPL::applyReportedOwnAddress()
{
    sockaddr_storage current_best_ext_address_guess ;
    {
	    RS_STACK_MUTEX(mPeerMtx);

	    for(auto it(mReportedOwnAddresses.begin());it!=mReportedOwnAddresses.end();)
		    if(!mLinkMgr->isOnline(it->first))
			    it = mReportedOwnAddresses.erase(it) ;
		    else
			    ++it ;

	    uint32_t count ;

	    if(!locked_computeCurrentBestOwnExtAddressCandidate(current_best_ext_address_guess,count))
		    return true ;

	    std::cerr << "p3PeerMgr::  Current external address is calculated to be: " << sockaddr_storage_iptostring(current_best_ext_address_guess) << " (simultaneously reported by " << count << " profiles)." << std::endl;

	    // Each change resets the network: a single profile cannot ask for one with every message.

	    sockaddr_storage best(current_best_ext_address_guess) ;
	    sockaddr_storage_ipv6_to_ipv4(best) ;

	    // Not passed on when it is the known one: it has no port, which would count as a change.
	    const bool known = sockaddr_storage_sameip(best, mOwnState.serveraddr) ;

	    if(!known && count < 2)
	    {
		    if(loneAddressReportTooEarly(mLoneAddressReportTS))
		    {
			    mLoneAddressReportWaits = true ;
			    return false ;
		    }
		    mLoneAddressReportTS = time(nullptr) ;
	    }
	    mLoneAddressReportWaits = false ;

	    if(known)
		    return true ;
    }

    mNetMgr->setExtAddress(current_best_ext_address_guess);	// setExtAddress will only send an event if the address actually changed.
    return true ;
}

bool p3PeerMgrIMPL::addCandidateForOwnExternalAddress(const RsPeerId &from, const sockaddr_storage &addr)
{
    // The algorithm is the following:
    // - collect for each friend the last external connection address that is reported
    // - everytime the list is changed, parse it entirely and
    //		* emit a warnign when the address is unknown
    // 		* if multiple peers report the same address => notify the LinkMgr that the external address had changed.

	sockaddr_storage addr_filtered ;
	sockaddr_storage_clear(addr_filtered) ;
	sockaddr_storage_copyip(addr_filtered,addr) ;

#ifndef PEER_DEBUG
	std::cerr << "Own external address is " << sockaddr_storage_iptostring(addr_filtered) << ", as reported by friend " << from << std::endl;
#endif

	if(!sockaddr_storage_isExternalNet(addr_filtered))
	{
#ifdef PEER_DEBUG
		std::cerr << "  address is not an external address. Returning false" << std::endl ;
#endif
		return false ;
	}

    // Update a list of own IPs:
    //	- remove old values for that same peer
    //	- remove values for non connected peers

    {
	    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/
	    mReportedOwnAddresses[from] = addr_filtered ;
    }

    if(!applyReportedOwnAddress())
	    return false ;

    // now current

    sockaddr_storage own_addr ;

    if(!mNetMgr->getExtAddress(own_addr))
    {
#ifdef PEER_DEBUG
        std::cerr << "  cannot get current external address. Returning false" << std::endl;
#endif
        return false ;
    }
#ifdef PEER_DEBUG
    std::cerr << "  current external address is known to be " << sockaddr_storage_iptostring(own_addr) << std::endl;
#endif

    // Notify for every friend that has reported a wrong external address, except if that address is in the IP whitelist.

	if((rsBanList && !rsBanList->isAddressAccepted(addr_filtered, RSBANLIST_CHECKING_FLAGS_WHITELIST))
	        && !sockaddr_storage_sameip(own_addr, addr_filtered) )
	{
		RsInfo() << __PRETTY_FUNCTION__ << " Peer " << from
		         << " reports a connection address (" << addr_filtered
		         <<") that is not your current external address ("
		        << own_addr << "). This is weird." << std::endl;

		if(rsEvents)
		{
            auto ev = std::make_shared<RsFriendListEvent>();
			ev->mSslId = from;
			ev->mOwnLocator = RsUrl(own_addr);
			ev->mReportedLocator = RsUrl(addr);
            ev->mEventCode = RsFriendListEventCode::NODE_REPORTS_WRONG_IP;
			rsEvents->postEvent(ev);
		}
	}

    // we could also sweep over all connected friends and see if some report a different address.

    return true ;
}

bool p3PeerMgrIMPL::locked_computeCurrentBestOwnExtAddressCandidate(sockaddr_storage& addr, uint32_t& count)
{
	sockaddr_storage_clear(addr);
    std::map<sockaddr_storage, pqi::ZeroedInt> addr_counts ;

    // One vote per profile, however many nodes it has, except ours.
    std::set<std::pair<sockaddr_storage, RsPgpId> > votes ;

    for(std::map<RsPeerId,sockaddr_storage>::iterator it(mReportedOwnAddresses.begin());it!=mReportedOwnAddresses.end();++it)
    {
	    auto fit = mFriendList.find(it->first) ;
	    if(fit == mFriendList.end())
		    continue ;

	    if(fit->second.gpg_id == mOwnState.gpg_id || votes.insert(std::make_pair(it->second, fit->second.gpg_id)).second)
		    ++addr_counts[it->second].n ;
    }

#ifdef PEER_DEBUG
    std::cerr << "Current ext addr statistics:" << std::endl;
#endif

    count = 0 ;

    for(std::map<sockaddr_storage, pqi::ZeroedInt>::const_iterator it(addr_counts.begin());it!=addr_counts.end();++it)
    {
        // on equal votes, the address we already have
        sockaddr_storage candidate(it->first) ;
        sockaddr_storage_ipv6_to_ipv4(candidate) ;

        if(uint32_t(it->second.n) > count || (uint32_t(it->second.n) == count && sockaddr_storage_sameip(candidate, mOwnState.serveraddr)))
        {
            addr = it->first ;
            count = it->second.n ;
        }

#ifdef PEER_DEBUG
        std::cerr << sockaddr_storage_iptostring(it->first) << " : " << it->second.n << std::endl;
#endif
    }

    return count > 0 ;
}

bool p3PeerMgrIMPL::getExtAddressReportedByFriends(sockaddr_storage &addr, uint8_t& /*isstable*/)
{
        RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        uint32_t count =0;

        locked_computeCurrentBestOwnExtAddressCandidate(addr,count) ;

#ifdef PEER_DEBUG
        std::cerr << "Estimation count = " << count << ". Trusted? = " << (count>=2) << std::endl;
#endif

        return count >= 2 ;// 2 is not conservative enough. 3 should be probably better.
}

static bool cleanIpList(std::list<pqiIpAddress>& lst,const RsPeerId& pid,p3LinkMgr *link_mgr)
{
    bool changed = false ;
#ifdef PEER_DEBUG
    rstime_t now = time(NULL) ;
#endif

    for(std::list<pqiIpAddress>::iterator it2(lst.begin());it2 != lst.end();)
    {
#ifdef PEER_DEBUG
    std::cerr << "Checking IP address " << sockaddr_storage_iptostring( (*it2).mAddr) << " for peer " << pid << ", age = " << now - (*it2).mSeenTime << std::endl;
#else
    /* remove unused parameter warnings */
    (void) pid;
#endif
		if(!link_mgr->checkPotentialAddr((*it2).mAddr))
      {
#ifdef PEER_DEBUG
        std::cerr << "  (SS) Removing Banned/old IP address " << sockaddr_storage_iptostring( (*it2).mAddr) << " from peer " << pid << ", age = " << now - (*it2).mSeenTime << std::endl;
#endif

            std::list<pqiIpAddress>::iterator ittmp = it2 ;
            ++ittmp ;
            lst.erase(it2) ;
            it2 = ittmp ;

            changed = true ;
        }
        else
            ++it2 ;
    }

    return changed ;
}

bool    p3PeerMgrIMPL::updateAddressList(const RsPeerId& id, const pqiIpAddrSet &addrs)
{
#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::setAddressList() called for id : " << id << std::endl;
#endif
    // first clean the list from potentially banned IPs.

    pqiIpAddrSet clean_set = addrs ;

    cleanIpList(clean_set.mExt.mAddrs,id,mLinkMgr) ;
    cleanIpList(clean_set.mLocal.mAddrs,id,mLinkMgr) ;

	// A hidden node keeps the addresses of its friends only if it dials them.
	bool am_I_a_hidden_node = isHiddenNode(getOwnId()) && !normalFriendsThroughTor() ;

	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	/* check if it is our own ip */
	if (id == getOwnId())
	{
        pqiIpAddrSet before;
        if(addrProbe()) before = mOwnState.ipAddrs;
        mOwnState.ipAddrs.updateAddrs(clean_set);
        addrProbeLogNew(id, before, mOwnState.ipAddrs, addrProbeWay("address list"));
		return true;
	}

	/* check if it is a friend */
	std::map<RsPeerId, peerState>::iterator it;
	if (mFriendList.end() == (it = mFriendList.find(id)))
	{
#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::setLocalAddress() cannot add addres info : peer id not found in friend list. id: " << id << std::endl;
#endif
		return false;
	}

	/* "it" points to peer */

	pqiIpAddrSet probeBefore;
	if(addrProbe()) probeBefore = it->second.ipAddrs;
	if(!am_I_a_hidden_node)
		it->second.ipAddrs.updateAddrs(clean_set);
	else
		it->second.ipAddrs.clear();
	addrProbeLogNew(id, probeBefore, it->second.ipAddrs, addrProbeWay("address list"));

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::setLocalAddress() Updated Address for: " << id;
	std::cerr << std::endl;
	std::string addrstr;
	it->second.ipAddrs.printAddrs(addrstr);
	std::cerr << addrstr;
	std::cerr << std::endl;
#endif

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS); /**** INDICATE MSG CONFIG CHANGED! *****/

	return true;
}


bool    p3PeerMgrIMPL::updateCurrentAddress(const RsPeerId& id, const pqiIpAddress &addr)
{
#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::updateCurrentAddress() called for id : " << id << std::endl;
#endif

	/* The address of a link we made is the one we dialed, which can be an
	 * IPv4 address in its IPv4-mapped IPv6 form (from a certificate). Every
	 * IPv6 address counts as private, so it is classified, and kept as the
	 * friend's current address, in its IPv4 form. */
	if (addr.mAddr.ss_family == AF_INET6)
	{
		pqiIpAddress ipv4Addr(addr);
		if (sockaddr_storage_ipv6_to_ipv4(ipv4Addr.mAddr))
			return updateCurrentAddress(id, ipv4Addr);
	}

	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	/* cannot be own id */

	/* check if it is a friend */
	std::map<RsPeerId, peerState>::iterator it;
	if (mFriendList.end() == (it = mFriendList.find(id)))
	{
			std::cerr << "p3PeerMgrIMPL::updateCurrentAddress() ERROR peer id not found: " << id << std::endl;
			return false;
	}

	pqiIpAddrSet probeBefore;
	if(addrProbe()) probeBefore = it->second.ipAddrs;
	if (sockaddr_storage_isPrivateNet(addr.mAddr))
	{
		it->second.ipAddrs.updateLocalAddrs(addr);
		it->second.localaddr = addr.mAddr;
	}
	else
	{
		it->second.ipAddrs.updateExtAddrs(addr);
		it->second.serveraddr = addr.mAddr;
	}
	addrProbeLogNew( id, probeBefore, it->second.ipAddrs,
	                 addrProbeWay("connection made by us") );

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::updatedCurrentAddress() Updated Address for: " << id;
	std::cerr << std::endl;
	std::string addrstr;
	it->second.ipAddrs.printAddrs(addrstr);
	std::cerr << addrstr;
	std::cerr << std::endl;
#endif

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS); /**** INDICATE MSG CONFIG CHANGED! *****/

	return true;
}


bool    p3PeerMgrIMPL::updateLastContact(const RsPeerId& id)
{
#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::updateLastContact() called for id : " << id << std::endl;
#endif

	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	/* cannot be own id */

	/* check if it is a friend */
	std::map<RsPeerId, peerState>::iterator it;
	if (mFriendList.end() == (it = mFriendList.find(id)))
	{
			std::cerr << "p3PeerMgrIMPL::updateLastContact() ERROR peer id not found: " << id << std::endl;
			return false;
	}

	it->second.lastcontact = time(NULL);

	IndicateConfigChanged(); /**** INDICATE MSG CONFIG CHANGED! *****/

	return true;
}

bool    p3PeerMgrIMPL::setNetworkMode(const RsPeerId &id, uint32_t netMode)
{
	if (id == AuthSSL::getAuthSSL()->OwnId())
	{
		return setOwnNetworkMode(netMode);
	}

	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/
	/* check if it is a friend */
	std::map<RsPeerId, peerState>::iterator it;
	if (mFriendList.end() == (it = mFriendList.find(id)))
	{
			return false;
	}

	bool changed = false;

	/* "it" points to peer */
	if (it->second.netMode != netMode)
	{
		it->second.netMode = netMode;
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS); /**** INDICATE MSG CONFIG CHANGED! *****/
		changed = true;
	}

	return changed;
}

bool p3PeerMgrIMPL::setPeerVersion(const RsPeerId& id, const std::string& version)
{
	RS_STACK_MUTEX(mPeerMtx);

	auto it = mFriendList.find(id);
	if(it == mFriendList.end()) return false;

	if(!version.empty() && it->second.version != version)
	{
		it->second.version = version;
		IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS);
	}
	return true;
}

bool p3PeerMgrIMPL::getPeerVersion(const RsPeerId& id, std::string& version)
{
	RS_STACK_MUTEX(mPeerMtx);

	auto it = mFriendList.find(id);
	if(it == mFriendList.end() || it->second.version.empty()) return false;

	version = it->second.version;
	return true;
}

bool    p3PeerMgrIMPL::setLocation(const RsPeerId &id, const std::string &location)
{
        bool changed = false;

        RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
        std::cerr << "p3PeerMgrIMPL::setLocation() called for id : " << id << "; with location " << location << std::endl;
#endif
        if (id == AuthSSL::getAuthSSL()->OwnId())
        {
            if (mOwnState.location.compare(location) != 0) {
                mOwnState.location = location;
                changed = true;
            }
            IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS); /**** INDICATE MSG CONFIG CHANGED! *****/
            return changed;
        }

        /* check if it is a friend */
        std::map<RsPeerId, peerState>::iterator it;
        if (mFriendList.end() != (it = mFriendList.find(id))) {
            if (it->second.location.compare(location) != 0) {
                it->second.location = location;
                changed = true;
            }
        }
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS); /**** INDICATE MSG CONFIG CHANGED! *****/
        return changed;
}

bool    p3PeerMgrIMPL::setVisState(const RsPeerId &id, uint16_t vs_disc, uint16_t vs_dht)
{
	{
		std::string out;
		rs_sprintf(out, "p3PeerMgr::setVisState(%s, %u, %u)", id.toStdString().c_str(), vs_disc, vs_dht);
		rslog(RSL_WARNING, p3peermgrzone, out);
	}

	if (id == AuthSSL::getAuthSSL()->OwnId())
	{
		return setOwnVisState(vs_disc, vs_dht);
	}

	bool isFriend = false;
	bool changed = false;
	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		/* check if it is a friend */
		std::map<RsPeerId, peerState>::iterator it;
		if (mFriendList.end() == (it = mFriendList.find(id)))
		{
				return false;
		}
		else
		{
			isFriend = true;
		}

		/* "it" points to peer */
		if ((it->second.vs_disc != vs_disc) || (it->second.vs_dht != vs_dht))
		{
			it->second.vs_disc = vs_disc;
			it->second.vs_dht = vs_dht;
			changed = true;

#ifdef PEER_DEBUG
			std::cerr << "p3PeerMgrIMPL::setVisState(" << id << ", DISC: " << vs_disc << " DHT: " << vs_dht << ") ";
			std::cerr << " NAME: " << it->second.name;

			switch(it->second.vs_disc)
			{
				default:
				case RS_VS_DISC_OFF:
					std::cerr << " NO-DISC ";
					break;
				case RS_VS_DISC_MINIMAL:
					std::cerr << " MIN-DISC ";
					break;
				case RS_VS_DISC_FULL:
					std::cerr << " FULL-DISC ";
					break;
			}
			switch(it->second.vs_dht)
			{
				default:
				case RS_VS_DHT_OFF:
					std::cerr << " NO-DHT ";
					break;
				case RS_VS_DHT_PASSIVE:
					std::cerr << " PASSIVE-DHT ";
					break;
				case RS_VS_DHT_FULL:
					std::cerr << " FULL-DHT ";
					break;
			}
			std::cerr << std::endl;
#endif
		}
	}
	if(isFriend && changed)
	{
		mLinkMgr->setFriendVisibility(id, vs_dht != RS_VS_DHT_OFF);
	}

    if (changed)
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS); /**** INDICATE MSG CONFIG CHANGED! *****/

	return changed;
}




/*******************************************************************/


/**********************************************************************
 **********************************************************************
 ******************** p3Config functions ******************************
 **********************************************************************
 **********************************************************************/

        /* Key Functions to be overloaded for Full Configuration */

RsSerialiser *p3PeerMgrIMPL::setupSerialiser()
{
	RsSerialiser *rss = new RsSerialiser();
	rss->addSerialType(new RsPeerConfigSerialiser());
	rss->addSerialType(new RsGeneralConfigSerialiser()) ;

	return rss;
}


bool p3PeerMgrIMPL::saveList(bool &cleanup, std::list<RsItem *>& saveData)
{
	/* create a list of current peers */
    cleanup = true;
	bool useExtAddrFinder = mNetMgr->getIPServersEnabled();

	/* gather these information before mPeerMtx is locked! */
	struct sockaddr_storage proxy_addr_tor, proxy_addr_i2p;
	getProxyServerAddress(RS_HIDDEN_TYPE_TOR, proxy_addr_tor);
	getProxyServerAddress(RS_HIDDEN_TYPE_I2P, proxy_addr_i2p);

	mPeerMtx.lock(); /****** MUTEX LOCKED *******/

	RsPeerNetItem *item = new RsPeerNetItem();
	item->clear();

	item->nodePeerId = getOwnId();
	item->pgpId = mOwnState.gpg_id;
	item->location = mOwnState.location;

#if 0
	if (mOwnState.netMode & RS_NET_MODE_TRY_EXT)
	{
		item->netMode = RS_NET_MODE_EXT;
	}
	else if (mOwnState.netMode & RS_NET_MODE_TRY_UPNP)
	{
		item->netMode = RS_NET_MODE_UPNP;
	}
	else
	{
		item->netMode = RS_NET_MODE_UDP;
	}
#endif
	item->netMode = mOwnState.netMode;

	item->vs_disc = mOwnState.vs_disc;
	item->vs_dht = mOwnState.vs_dht;

	item->lastContact = mOwnState.lastcontact;

	item->localAddrV4.addr = mOwnState.localaddr;
	item->extAddrV4.addr = mOwnState.serveraddr;
	sockaddr_storage_clear(item->localAddrV6.addr);
	sockaddr_storage_clear(item->extAddrV6.addr);

	item->dyndns = mOwnState.dyndns;
	mOwnState.ipAddrs.mLocal.loadTlv(item->localAddrList);
	mOwnState.ipAddrs.mExt.loadTlv(item->extAddrList);
	item->domain_addr = mOwnState.hiddenDomain;
	item->domain_port = mOwnState.hiddenPort;

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgrIMPL::saveList() Own Config Item:" << std::endl;
	item->print(std::cerr, 10);
	std::cerr << std::endl;
#endif

	saveData.push_back(item);

	/* iterate through all friends and save */
        std::map<RsPeerId, peerState>::iterator it;
	for(it = mFriendList.begin(); it != mFriendList.end(); ++it)
	{
		item = new RsPeerNetItem();
		item->clear();

		item->nodePeerId = it->first;
		item->pgpId = (it->second).gpg_id;
		item->location = (it->second).location;
		item->netMode = (it->second).netMode;
		item->vs_disc = (it->second).vs_disc;
		item->vs_dht = (it->second).vs_dht;

		item->lastContact = (it->second).lastcontact;

		item->localAddrV4.addr = (it->second).localaddr;
		item->extAddrV4.addr = (it->second).serveraddr;
		sockaddr_storage_clear(item->localAddrV6.addr);
		sockaddr_storage_clear(item->extAddrV6.addr);


		item->dyndns = (it->second).dyndns;
		(it->second).ipAddrs.mLocal.loadTlv(item->localAddrList);
		(it->second).ipAddrs.mExt.loadTlv(item->extAddrList);

		item->domain_addr = (it->second).hiddenDomain;
		item->domain_port = (it->second).hiddenPort;

		saveData.push_back(item);
#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgrIMPL::saveList() Peer Config Item:" << std::endl;
		item->print(std::cerr, 10);
		std::cerr << std::endl;
#endif
	}

	RsPeerBandwidthLimitsItem *pblitem = new RsPeerBandwidthLimitsItem ;
    	pblitem->peers = mPeerBandwidthLimits ;
	saveData.push_back(pblitem) ;

	RsPeerServicePermissionItem *sitem = new RsPeerServicePermissionItem ;

	for(std::map<RsPgpId,ServicePermissionFlags>::const_iterator it(mFriendsPermissionFlags.begin());it!=mFriendsPermissionFlags.end();++it)
	{
		sitem->pgp_ids.push_back(it->first) ;
		sitem->service_flags.push_back(it->second) ;
	}

	saveData.push_back(sitem) ;

	// Now save config for network digging strategies

	RsConfigKeyValueSet *vitem = new RsConfigKeyValueSet ;

	RsTlvKeyValue kv;
	kv.key = kConfigKeyNormalFriendsThroughTor;
	kv.value = mNormalFriendsThroughTor ? "TRUE" : "FALSE";
	vitem->tlvkvs.pairs.push_back(kv) ;

	kv.key = kConfigKeyExtIpFinder;
	kv.value = (useExtAddrFinder)?"TRUE":"FALSE" ;
	vitem->tlvkvs.pairs.push_back(kv) ;

	// Age limits of the address histories (mPeerMtx is held here)
	kv.key = kConfigKeyOwnAddressMaxAge;
	kv.value = std::to_string(mOwnAddressMaxAgeDays);
	vitem->tlvkvs.pairs.push_back(kv) ;

	kv.key = kConfigKeyFriendAddressMaxAge;
	kv.value = std::to_string(mFriendAddressMaxAgeDays);
	vitem->tlvkvs.pairs.push_back(kv) ;


	// Store Proxy Server.
	// Tor
#ifdef PEER_DEBUG
	std::cerr << "Saving proxyServerAddress for Tor: " << sockaddr_storage_tostring(proxy_addr_tor);
	std::cerr << std::endl;
#endif

	kv.key = kConfigKeyProxyServerIpAddrTor;
	kv.value = sockaddr_storage_iptostring(proxy_addr_tor);
	vitem->tlvkvs.pairs.push_back(kv) ;

	kv.key = kConfigKeyProxyServerPortTor;
	kv.value = sockaddr_storage_porttostring(proxy_addr_tor);
	vitem->tlvkvs.pairs.push_back(kv) ;

	// I2P
#ifdef PEER_DEBUG
	std::cerr << "Saving proxyServerAddress for I2P: " << sockaddr_storage_tostring(proxy_addr_i2p);
	std::cerr << std::endl;
#endif

	kv.key = kConfigKeyProxyServerIpAddrI2P;
	kv.value = sockaddr_storage_iptostring(proxy_addr_i2p);
	vitem->tlvkvs.pairs.push_back(kv) ;

	kv.key = kConfigKeyProxyServerPortI2P;
	kv.value = sockaddr_storage_porttostring(proxy_addr_i2p);
	vitem->tlvkvs.pairs.push_back(kv) ;

	for(const RsPeerId& id : mNoDialList)
	{
		kv.key = kConfigKeyNoDialNode;
		kv.value = id.toStdString();
		vitem->tlvkvs.pairs.push_back(kv) ;
	}

	/* The name and fingerprint given by a short invite: nothing else knows them
	 * until the PGP key is received. */
	for(const auto& friendIt : mFriendList)
	{
		const peerState& ps = friendIt.second;
		if(!ps.skip_pgp_signature_validation) continue;

		if(!ps.name.empty())
		{
			kv.key = kConfigKeyFriendName + friendIt.first.toStdString();
			kv.value = ps.name;
			vitem->tlvkvs.pairs.push_back(kv);
		}
		if(!ps.fpr.isNull())
		{
			kv.key = kConfigKeyFriendFingerprint + friendIt.first.toStdString();
			kv.value = ps.fpr.toStdString();
			vitem->tlvkvs.pairs.push_back(kv);
		}
	}

	for(const auto& friendIt : mFriendList)
		if(!friendIt.second.version.empty())
		{
			kv.key = kConfigKeyFriendVersion + friendIt.first.toStdString();
			kv.value = friendIt.second.version;
			vitem->tlvkvs.pairs.push_back(kv);
		}

	saveData.push_back(vitem);

	/* save groups */

    for ( std::map<RsNodeGroupId,RsGroupInfo>::iterator groupIt = groupList.begin(); groupIt != groupList.end(); ++groupIt)
    {
        RsNodeGroupItem *itm = new RsNodeGroupItem(groupIt->second);
        saveData.push_back(itm) ;
    }

	return true;
}

bool p3PeerMgrIMPL::getMaxRates(const RsPeerId& pid,uint32_t& maxUp,uint32_t& maxDn)
{
	RsPgpId pgp_id ;

	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		std::map<RsPeerId, peerState>::const_iterator it = mFriendList.find(pid) ;

		if(it == mFriendList.end())
		{
			maxUp = 0;
			maxDn = 0;
			return false ;
		}

		pgp_id = it->second.gpg_id ;
	}

	return getMaxRates(pgp_id,maxUp,maxDn) ;
}

bool p3PeerMgrIMPL::getMaxRates(const RsPgpId& pid,uint32_t& maxUp,uint32_t& maxDn)
{
    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

    std::map<RsPgpId,PeerBandwidthLimits>::const_iterator it2 = mPeerBandwidthLimits.find(pid) ;

    if(it2 != mPeerBandwidthLimits.end())
    {
	    maxUp = it2->second.max_up_rate_kbs ;
	    maxDn = it2->second.max_dl_rate_kbs ;
	    return true ;
    }
    else
    {
	    maxUp = 0;
	    maxDn = 0;
	    return false ;
    }
}
bool p3PeerMgrIMPL::setMaxRates(const RsPgpId& pid,uint32_t maxUp,uint32_t maxDn)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        PeerBandwidthLimits& p(mPeerBandwidthLimits[pid]) ;

        if(maxUp == p.max_up_rate_kbs && maxDn == p.max_dl_rate_kbs)
            return true ;

        std::cerr << "Updating max rates for peer " << pid << " to " << maxUp << " kB/s (up), " << maxDn << " kB/s (dn)" << std::endl;

        p.max_up_rate_kbs = maxUp ;
        p.max_dl_rate_kbs = maxDn ;

        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_LESS);

        return true ;
}

void    p3PeerMgrIMPL::saveDone()
{
	/* clean up the save List */
	std::list<RsItem *>::iterator it;
	for(it = saveCleanupList.begin(); it != saveCleanupList.end(); ++it)
	{
		delete (*it);
	}

	saveCleanupList.clear();

	/* unlock mutex */
	mPeerMtx.unlock(); /****** MUTEX UNLOCKED *******/
}

bool  p3PeerMgrIMPL::loadList(std::list<RsItem *>& load)
{
    // DEFAULTS.
    bool useExtAddrFinder = true;
    std::string proxyIpAddressTor = kConfigDefaultProxyServerIpAddr;
    uint16_t    proxyPortTor = kConfigDefaultProxyServerPortTor;
    std::string proxyIpAddressI2P = kConfigDefaultProxyServerIpAddr;
    uint16_t    proxyPortI2P = kConfigDefaultProxyServerPortI2P;

    if (load.empty()) {
	    std::cerr << "p3PeerMgrIMPL::loadList() list is empty, it may be a configuration problem."  << std::endl;
	    return false;
    }

#ifdef PEER_DEBUG
    std::cerr << "p3PeerMgrIMPL::loadList() Item Count: " << load.size() << std::endl;
#endif

	// Read first: it decides whether the addresses of the friends are kept.
	for(RsItem* item : load)
		if(auto* config = dynamic_cast<RsConfigKeyValueSet*>(item))
			for(const RsTlvKeyValue& kv : config->tlvkvs.pairs)
				if(kv.key == kConfigKeyNormalFriendsThroughTor)
				{
					RS_STACK_MUTEX(mPeerMtx);
					mNormalFriendsThroughTor = (kv.value == "TRUE");
				}

    RsPeerId ownId = getOwnId();
	bool am_I_a_hidden_node = isHiddenNode(ownId) ;

    /* The own node's item sets the network mode, the local and the external
     * address, and each change resets the network (up to half a second each:
     * the UDP stacks wait for their receive thread). Reset it once, after the
     * loop. */
    mNetMgr->holdNetReset();

    /* load the list of peers */
    std::list<RsItem *>::iterator it;
    for(it = load.begin(); it != load.end(); ++it)
    {
	    RsPeerNetItem *pitem = dynamic_cast<RsPeerNetItem *>(*it);
	    if (pitem)
	    {
		    RsPeerId peer_id = pitem->nodePeerId ;
		    RsPgpId peer_pgp_id = pitem->pgpId ;

		    if (peer_id == ownId)
		    {
#ifdef PEER_DEBUG
			    std::cerr << "p3PeerMgrIMPL::loadList() Own Config Item:" << std::endl;
			    pitem->print(std::cerr, 10);
			    std::cerr << std::endl;
#endif
			    /* add ownConfig */
			    setOwnNetworkMode(pitem->netMode);
			    setOwnVisState(pitem->vs_disc, pitem->vs_dht);

                mOwnState.gpg_id = AuthPGP::getPgpOwnId();
			    mOwnState.location = AuthSSL::getAuthSSL()->getOwnLocation();
		    }
		    else
		    {
#ifdef PEER_DEBUG
			    std::cerr << "p3PeerMgrIMPL::loadList() Peer Config Item:" << std::endl;
			    pitem->print(std::cerr, 10);
			    std::cerr << std::endl;
#endif
			    /* ************* */
			    // permission flags is used as a mask for the existing perms, so we set it to 0xffff

                RsPeerDetails det ;
                if(!rsPeers->getGPGDetails(peer_pgp_id,det))
                {
                    // would be better to add flags into RsPeerNetItem so that we already have this information. However, it's possible that the PGP key
                    // has been added in the meantime, so the peer would be loaded with the right pGP key attached.

					RsInfo() << __PRETTY_FUNCTION__ << " loading SSL-only " << "friend: " << peer_id << " " << pitem->location << std::endl;
					addSslOnlyFriend(peer_id,peer_pgp_id);
					setNetworkMode(peer_id, pitem->netMode);
					setVisState(peer_id, pitem->vs_disc, pitem->vs_dht);
					if(pitem->netMode == RS_NET_MODE_HIDDEN) mLinkMgr->setFriendVisibility(peer_id, false);
                }
                else if(!addFriend( peer_id, peer_pgp_id, pitem->netMode, pitem->vs_disc, pitem->vs_dht, pitem->lastContact, RS_NODE_PERM_ALL ))
				{
					RsInfo() << __PRETTY_FUNCTION__ << " cannot add friend friend: " << peer_id << " " << pitem->location << ". Somthing's wrong." << std::endl;
				}
			    setLocation(pitem->nodePeerId, pitem->location);
		    }

		    if (pitem->netMode == RS_NET_MODE_HIDDEN)
		    {
			    /* set only the hidden stuff & localAddress */
			    setLocalAddress(peer_id, pitem->localAddrV4.addr);
			    setHiddenDomainPort(peer_id, pitem->domain_addr, pitem->domain_port);

		    }
		    else
		    {
			    pqiIpAddrSet addrs;

				if(!am_I_a_hidden_node || normalFriendsThroughTor())	// clear IPs if w're a hidden node that never dials them. Friend's clear node IPs where previously sent.
				{
					setLocalAddress(peer_id, pitem->localAddrV4.addr);
					setExtAddress(peer_id, pitem->extAddrV4.addr);
					setDynDNS (peer_id, pitem->dyndns);

					/* convert addresses */
					addrs.mLocal.extractFromTlv(pitem->localAddrList);
					addrs.mExt.extractFromTlv(pitem->extAddrList);
				}

				addrProbeSetOrigin("config");
				updateAddressList(peer_id, addrs);
				addrProbeSetOrigin(std::string());
		    }

		    delete(*it);

		    continue;
	    }

	    RsConfigKeyValueSet *vitem = dynamic_cast<RsConfigKeyValueSet *>(*it) ;
	    if (vitem)
	    {
		    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
		    std::cerr << "p3PeerMgrIMPL::loadList() General Variable Config Item:" << std::endl;
		    vitem->print(std::cerr, 10);
		    std::cerr << std::endl;
#endif
		    std::list<RsTlvKeyValue>::iterator kit;
		    for(kit = vitem->tlvkvs.pairs.begin(); kit != vitem->tlvkvs.pairs.end(); ++kit)
		    {
			    if (kit->key == kConfigKeyExtIpFinder)
			    {
				    useExtAddrFinder = (kit->value == "TRUE");
#ifdef PEER_DEBUG
				    std::cerr << "setting use_extr_addr_finder to " << useExtAddrFinder << std::endl ;
#endif
			    }
			    // Tor
			    else if (kit->key == kConfigKeyProxyServerIpAddrTor)
			    {
				    proxyIpAddressTor = kit->value;
#ifdef PEER_DEBUG
				    std::cerr << "Loaded proxyIpAddress for Tor: " << proxyIpAddressTor;
				    std::cerr << std::endl ;
#endif

			    }
			    else if (kit->key == kConfigKeyProxyServerPortTor)
			    {
                    uint16_t p = atoi(kit->value.c_str());

                    if(p >= 1024)
						proxyPortTor = p;
#ifdef PEER_DEBUG
				    std::cerr << "Loaded proxyPort for Tor: " << proxyPortTor;
				    std::cerr << std::endl ;
#endif
			    }
			    // I2p
			    else if (kit->key == kConfigKeyProxyServerIpAddrI2P)
			    {
				    proxyIpAddressI2P = kit->value;
#ifdef PEER_DEBUG
				    std::cerr << "Loaded proxyIpAddress for I2P: " << proxyIpAddressI2P;
				    std::cerr << std::endl ;
#endif
			    }
			    else if (kit->key == kConfigKeyNoDialNode)
			    {
				    RsPeerId id(kit->value);
				    if(!id.isNull()) mNoDialList.insert(id);
			    }
			    else if (kit->key == kConfigKeyProxyServerPortI2P)
			    {
                    uint16_t p = atoi(kit->value.c_str());

                    if(p >= 1024)
						proxyPortI2P = p;
#ifdef PEER_DEBUG
				    std::cerr << "Loaded proxyPort for I2P: " << proxyPortI2P;
				    std::cerr << std::endl ;
#endif
			    }
			    else if ( kit->key == kConfigKeyOwnAddressMaxAge ||
			              kit->key == kConfigKeyFriendAddressMaxAge )
			    {
				    char* end = nullptr;
				    unsigned long days = strtoul(kit->value.c_str(), &end, 10);
				    if(end != kit->value.c_str() && days <= kMaxAddressMaxAgeDays)
				    {
					    if(kit->key == kConfigKeyOwnAddressMaxAge)
						    mOwnAddressMaxAgeDays = static_cast<uint32_t>(days);
					    else
						    mFriendAddressMaxAgeDays = static_cast<uint32_t>(days);
				    }
			    }
			    else if (kit->key.compare(0, kConfigKeyFriendName.size(), kConfigKeyFriendName) == 0)
			    {
				    /* The friends are saved, thus loaded, before this item */
				    auto fit = mFriendList.find(RsPeerId(kit->key.substr(kConfigKeyFriendName.size())));
				    if(fit != mFriendList.end() && fit->second.skip_pgp_signature_validation)
					    fit->second.name = kit->value;
			    }
			    else if (kit->key.compare(0, kConfigKeyFriendFingerprint.size(), kConfigKeyFriendFingerprint) == 0)
			    {
				    auto fit = mFriendList.find(RsPeerId(kit->key.substr(kConfigKeyFriendFingerprint.size())));
				    const RsPgpFingerprint fpr(kit->value);
				    if(fit != mFriendList.end() && fit->second.skip_pgp_signature_validation
				            && !fpr.isNull() && PGPHandler::pgpIdFromFingerprint(fpr) == fit->second.gpg_id)
					    fit->second.fpr = fpr;
			    }
			    else if (kit->key.compare(0, kConfigKeyFriendVersion.size(), kConfigKeyFriendVersion) == 0)
			    {
				    /* The friends are saved, thus loaded, before this item */
				    auto fit = mFriendList.find(RsPeerId(kit->key.substr(kConfigKeyFriendVersion.size())));
				    if(fit != mFriendList.end()) fit->second.version = kit->value;
			    }
		    }

		    delete(*it);

		    continue;
	    }

        RsNodeGroupItem *gitem2 = dynamic_cast<RsNodeGroupItem*>(*it) ;

        if (gitem2)
        {
            RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
            std::cerr << "p3PeerMgrIMPL::loadList() Peer group item:" << std::endl;
            gitem->print(std::cerr, 10);
            std::cerr << std::endl;
#endif
            RsGroupInfo info ;
            info.peerIds = gitem2->pgpList.ids ;
            info.id      = gitem2->id ;
            info.name    = gitem2->name ;
            info.flag    = gitem2->flag ;

            // Node groups only make sense for friends. Older GUIs let the own profile be added by mistake and
            // then offered no way to remove it from the friend list, so drop it here and re-save.
            if(info.peerIds.erase(mOwnState.gpg_id) > 0)
            {
                RsWarn() << "Removed own PGP profile " << mOwnState.gpg_id << " from node group \"" << info.name
                         << "\" (" << info.id << "): the own profile cannot be a group member." ;
                IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
            }

            std::cerr << "(II) Loaded group in new format. ID = " << info.id << std::endl;
            groupList[info.id] = info ;

			delete *it ;
            continue;
        }
	    RsPeerBandwidthLimitsItem *pblitem = dynamic_cast<RsPeerBandwidthLimitsItem*>(*it) ;

	    if(pblitem)
	    {
		    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
		    std::cerr << "Loaded service permission item: " << std::endl;
#endif
	    		mPeerBandwidthLimits = pblitem->peers ;
	    }
	    RsPeerServicePermissionItem *sitem = dynamic_cast<RsPeerServicePermissionItem*>(*it) ;

	    if(sitem)
	    {
		    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
		    std::cerr << "Loaded service permission item: " << std::endl;
#endif

		    for(uint32_t i=0;i<sitem->pgp_ids.size();++i)
                if(AuthPGP::isPGPAccepted(sitem->pgp_ids[i]) || sitem->pgp_ids[i] == AuthPGP::getPgpOwnId())
			    {
				    mFriendsPermissionFlags[sitem->pgp_ids[i]] = sitem->service_flags[i] ;
#ifdef PEER_DEBUG
				    std::cerr << "   " << sitem->pgp_ids[i] << " - " << sitem->service_flags[i] << std::endl;
#endif
			    }
#ifdef PEER_DEBUG
			    else
				    std::cerr << "   " << sitem->pgp_ids[i] << " - Not a friend!" << std::endl;
#endif
	    }

	    delete (*it);
    }

    mNetMgr->releaseNetReset();

    {
	    /* set missing groupIds */

	    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        // Also filter out profiles in groups that are not friends. Normally this shouldn't be needed, but it's a precaution

        for(auto& group_pair:groupList)
        {
            for(auto profileIdIt(group_pair.second.peerIds.begin());profileIdIt!=group_pair.second.peerIds.end();)
                if(AuthPGP::isPGPAccepted(*profileIdIt) || *profileIdIt == AuthPGP::getPgpOwnId())
                    ++profileIdIt;
                else
                {
                    std::cerr << "(WW) filtering out profile " << profileIdIt->toStdString() << " from group " << group_pair.first.toStdString() << " because it is not a friend anymore" << std::endl;

                    auto tmp = profileIdIt;
                    ++tmp;
                    group_pair.second.peerIds.erase(profileIdIt);
                    profileIdIt=tmp;

                    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
                }
        }
    }

    // The nodes were added, and their DHT search started, before this list
    // was read.
    std::set<RsPeerId> noDial;
    getNoDialList(noDial);
    for(const RsPeerId& id : noDial)
	    mNetMgr->netAssistFriend(id, false);

    // If we are hidden - don't want ExtAddrFinder - ever!
    if (isHidden())
	    useExtAddrFinder = false;

    mNetMgr->setIPServersEnabled(useExtAddrFinder);

    // Configure Proxy Server.
    struct sockaddr_storage proxy_addr;
    // Tor
    sockaddr_storage_clear(proxy_addr);
    sockaddr_storage_ipv4_aton(proxy_addr, proxyIpAddressTor.c_str());
    sockaddr_storage_ipv4_setport(proxy_addr, proxyPortTor);

    if (sockaddr_storage_isValidNet(proxy_addr))
    {
	    setProxyServerAddress(RS_HIDDEN_TYPE_TOR, proxy_addr);
    }

    // I2P
    sockaddr_storage_clear(proxy_addr);
    sockaddr_storage_ipv4_aton(proxy_addr, proxyIpAddressI2P.c_str());
    sockaddr_storage_ipv4_setport(proxy_addr, proxyPortI2P);

    if (sockaddr_storage_isValidNet(proxy_addr))
    {
	    setProxyServerAddress(RS_HIDDEN_TYPE_I2P, proxy_addr);
    }

    load.clear() ;
    return true;
}


#if 0

void  printConnectState(std::ostream &out, peerState &peer)
{

	out << "Friend: " << peer.name << " Id: " << peer.id << " State: " << peer.state;
	if (peer.state & RS_PEER_S_FRIEND)
		out << " S:RS_PEER_S_FRIEND";
	if (peer.state & RS_PEER_S_ONLINE)
		out << " S:RS_PEER_S_ONLINE";
	if (peer.state & RS_PEER_S_CONNECTED)
		out << " S:RS_PEER_S_CONNECTED";
	out << " Actions: " << peer.actions;
	if (peer.actions & RS_PEER_NEW)
		out << " A:RS_PEER_NEW";
	if (peer.actions & RS_PEER_MOVED)
		out << " A:RS_PEER_MOVED";
	if (peer.actions & RS_PEER_CONNECTED)
		out << " A:RS_PEER_CONNECTED";
	if (peer.actions & RS_PEER_DISCONNECTED)
		out << " A:RS_PEER_DISCONNECTED";
	if (peer.actions & RS_PEER_CONNECT_REQ)
		out << " A:RS_PEER_CONNECT_REQ";

	out << std::endl;
	return;
}

#endif


/**********************************************************************
 **********************************************************************
 ************************** Groups ************************************
 **********************************************************************
 **********************************************************************/

bool p3PeerMgrIMPL::addGroup(RsGroupInfo &groupInfo)
{
	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        do { groupInfo.id = RsNodeGroupId::random(); } while(groupList.find(groupInfo.id) != groupList.end()) ;

        RsGroupInfo groupItem(groupInfo) ;

		// remove standard flag

        groupItem.flag &= ~RS_GROUP_FLAG_STANDARD;
        groupList[groupInfo.id] = groupItem;

        std::cerr << "(II) Added new group with ID " << groupInfo.id << ", name=\"" << groupInfo.name << "\"" << std::endl;
	}

    if(rsEvents)
    {
        auto e = std::make_shared<RsFriendListEvent>();
        e->mEventCode = RsFriendListEventCode::GROUP_ADDED ;
        rsEvents->postEvent(e);
    }

    IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);

	return true;
}

bool p3PeerMgrIMPL::editGroup(const RsNodeGroupId& groupId, RsGroupInfo &groupInfo)
{
    if (groupId.isNull())
		return false;

	bool changed = false;

    {
        RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        std::map<RsNodeGroupId,RsGroupInfo>::iterator it = groupList.find(groupId) ;

        if(it == groupList.end())
        {
            std::cerr << "(EE) cannot find local node group with ID " << groupId << std::endl;
            return false ;
        }

        if (it->second.flag & RS_GROUP_FLAG_STANDARD)
        {
            // can't edit standard groups
            std::cerr << "(EE) cannot edit standard group with ID " << groupId << std::endl;
            return false ;
        }
        else
        {
            changed = true;
            it->second = groupInfo;
        }
    }

    if (changed)
    {
        if(rsEvents)
        {
            auto e = std::make_shared<RsFriendListEvent>();
            e->mEventCode = RsFriendListEventCode::GROUP_CHANGED ;
            rsEvents->postEvent(e);
        }

        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
    }

	return changed;
}

bool p3PeerMgrIMPL::removeGroup(const RsNodeGroupId& groupId)
{
	bool changed = false;

	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        std::map<RsNodeGroupId,RsGroupInfo>::iterator it = groupList.find(groupId) ;

        if (it != groupList.end()) {
            if (it->second.flag & RS_GROUP_FLAG_STANDARD)
            {
				// can't remove standard groups
                std::cerr << "(EE) cannot remove standard group with ID " << groupId << std::endl;
                return false ;
            }
#warning csoler: we need to check that the local group is not used. Otherwise deleting it is going to cause problems!
//            else if(!it->second.used_gxs_groups.empty())
//            {
//                std::cerr << "(EE) cannot remove standard group with ID " << groupId << " because it is used in the following groups: " << std::endl;
//                for(std::set<RsGxsGroupId>::const_iterator it2(it->second.used_gxs_groups.begin());it2!=it->second.used_gxs_groups.end();++it2)
//                    std::cerr << "  " << *it2 << std::endl;
//
//                return false ;
//            }
            else
            {
				changed = true;
                groupList.erase(it);
			}
		}
	}

    if (changed)
    {
        if(rsEvents)
        {
            auto e = std::make_shared<RsFriendListEvent>();
            e->mEventCode = RsFriendListEventCode::GROUP_REMOVED ;
            rsEvents->postEvent(e);
        }
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
	}

	return changed;
}

bool p3PeerMgrIMPL::getGroupInfoByName(const std::string& groupName, RsGroupInfo &groupInfo)
{
    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

    for(std::map<RsNodeGroupId,RsGroupInfo>::iterator it = groupList.begin();it!=groupList.end();++it)
        if(it->second.name == groupName)
        {
            groupInfo = it->second ;
            return true ;
        }

    std::cerr << "(EE) getGroupInfoByName: no known group for name " << groupName << std::endl;
    return false ;
}
bool p3PeerMgrIMPL::getGroupInfo(const RsNodeGroupId& groupId, RsGroupInfo &groupInfo)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

    std::map<RsNodeGroupId,RsGroupInfo>::iterator it = groupList.find(groupId) ;

    if(it == groupList.end())
        return false ;

    groupInfo =  it->second;

    return true;
}

bool p3PeerMgrIMPL::getGroupInfoList(std::list<RsGroupInfo>& groupInfoList)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

	for(std::map<RsNodeGroupId,RsGroupInfo> ::const_iterator groupIt = groupList.begin(); groupIt != groupList.end(); ++groupIt)
		groupInfoList.push_back(groupIt->second) ;

	return true;
}

// groupId.isNull() && assign == false -> remove from all groups

bool p3PeerMgrIMPL::assignPeersToGroup(const RsNodeGroupId &groupId, const std::list<RsPgpId> &peerIds, bool assign)
{
    if (groupId.isNull() && assign == true)
		return false;

    if (peerIds.empty())
		return false;

	bool changed = false;

	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        for (std::map<RsNodeGroupId,RsGroupInfo>::iterator groupIt = groupList.begin(); groupIt != groupList.end(); ++groupIt)
            if (groupId.isNull() || groupIt->first == groupId)
            {
                RsGroupInfo& groupItem = groupIt->second;

                for (std::list<RsPgpId>::const_iterator peerIt = peerIds.begin(); peerIt != peerIds.end(); ++peerIt)
                {
                    //std::set<RsPgpId>::iterator peerIt1 = groupItem.peerIds.find(*peerIt);

                    if (assign)
                    {
                        // The own profile is not a friend and must never become a group member: the friend
                        // list cannot display it, so the user would have no way to undo the assignment.
                        if (*peerIt == mOwnState.gpg_id)
                        {
                            RsWarn() << "Refusing to add own PGP profile " << *peerIt << " to node group \""
                                     << groupItem.name << "\" (" << groupItem.id << ")." ;
                            continue;
                        }

                        groupItem.peerIds.insert(*peerIt);
                        changed = true;
                    }
                    else
                    {
                        groupItem.peerIds.erase(*peerIt);
                        changed = true;
					}
				}

                if (!groupId.isNull())
					break;
			}
	}

    if (changed)
    {
        if(rsEvents)
        {
            auto e = std::make_shared<RsFriendListEvent>();
            e->mEventCode = RsFriendListEventCode::GROUP_CHANGED ;
            rsEvents->postEvent(e);
        }
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
	}

	return changed;
}


/**********************************************************************
 **********************************************************************
 ******************** Service permission stuff ************************
 **********************************************************************
 **********************************************************************/

ServicePermissionFlags p3PeerMgrIMPL::servicePermissionFlags(const RsPeerId& ssl_id)
{
	RsPgpId gpg_id ;

	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		std::map<RsPeerId, peerState>::const_iterator it = mFriendList.find(ssl_id);

		if(it == mFriendList.end())
            return RS_NODE_PERM_DEFAULT ;

		gpg_id = it->second.gpg_id ;
	}

	return servicePermissionFlags(gpg_id) ;
}


ServicePermissionFlags p3PeerMgrIMPL::servicePermissionFlags(const RsPgpId& pgp_id)
{
	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		std::map<RsPgpId,ServicePermissionFlags>::const_iterator it = mFriendsPermissionFlags.find( pgp_id ) ;

		if(it == mFriendsPermissionFlags.end())
            return RS_NODE_PERM_DEFAULT ;
		else
			return it->second ;
	}
}
void p3PeerMgrIMPL::setServicePermissionFlags(const RsPgpId& pgp_id, const ServicePermissionFlags& flags)
{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

		// Check that we have a PGP id. This should not be necessary, but because
		// we use std::string, anything can get passed down here.
		//

		mFriendsPermissionFlags[pgp_id] = flags ;
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN); /**** INDICATE MSG CONFIG CHANGED! *****/
}

/**********************************************************************
 **********************************************************************
 ******************** Stuff moved from p3peers ************************
 **********************************************************************
 **********************************************************************/

bool p3PeerMgrIMPL::removeAllFriendLocations(const RsPgpId &gpgid)
{
	std::list<RsPeerId> sslIds;
	if (!getAssociatedPeers(gpgid, sslIds))
	{
		return false;
	}

	std::list<RsPeerId>::iterator it;
	for(it = sslIds.begin(); it != sslIds.end(); ++it)
	{
		removeFriend(*it, true);
	}

	return true;
}


bool	p3PeerMgrIMPL::getAssociatedPeers(const RsPgpId &gpg_id, std::list<RsPeerId> &ids)
{
	RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
	std::cerr << "p3PeerMgr::getAssociatedPeers() for id : " << gpg_id << std::endl;
#endif

	int count = 0;
	std::map<RsPeerId, peerState>::iterator it;
	for(it = mFriendList.begin(); it != mFriendList.end(); ++it)
	{
		if (it->second.gpg_id == gpg_id)
		{
			count++;
			ids.push_back(it->first);

#ifdef PEER_DEBUG
			std::cerr << "p3PeerMgr::getAssociatedPeers() found ssl id :  " << it->first << std::endl;
#endif

		}
	}

	return (count > 0);
}

// goes through the list of known friend IPs and remove the ones that are banned by p3LinkMgr.


bool p3PeerMgrIMPL::removeBannedIps()
{
    RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

#ifdef PEER_DEBUG
    std::cerr << "Cleaning known IPs for all peers." << std::endl;
#endif

    bool changed = false ;
    for( std::map<RsPeerId, peerState>::iterator it = mFriendList.begin(); it != mFriendList.end(); ++it)
    {
        if(cleanIpList(it->second.ipAddrs.mExt.mAddrs,it->first,mLinkMgr)) changed = true ;
        if(cleanIpList(it->second.ipAddrs.mLocal.mAddrs,it->first,mLinkMgr)) changed = true ;

        if(rsBanList!=NULL && !rsBanList->isAddressAccepted(it->second.serveraddr,RSBANLIST_CHECKING_FLAGS_BLACKLIST))
        {
            sockaddr_storage_clear(it->second.serveraddr) ;
            std::cerr << "(SS) Peer " << it->first << " has a banned server address. Wiping it out." << std::endl;
        }
    }

    if(cleanIpList(mOwnState.ipAddrs.mExt.mAddrs,mOwnState.id,mLinkMgr) ) changed = true ;
    if(cleanIpList(mOwnState.ipAddrs.mLocal.mAddrs,mOwnState.id,mLinkMgr) )  changed = true ;

    if(changed)
        IndicateConfigChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);

    return true ;
}

// /* This only removes SSL certs, that are old... Can end up with no Certs per GPG Id
//  * We are removing the concept of a "DummyId" - There is no need for it.
//  */
//
// bool isDummyFriend(RsPeerId id)
// {
// 	bool ret = (id.substr(0,5) == "dummy");
// 	return ret;
// }

/**
 * @brief p3PeerMgrIMPL::removeUnusedLocations Removes all location offline for RS_PEER_OFFLINE_DELETE seconds or more. Keeps the most recent location per PGP id.
 * @return true on success
 *
 * This function removes all location that are offline for too long defined by RS_PEER_OFFLINE_DELETE.
 * It also makes sure that at least one location (the most recent) is kept.
 *
 * The idea of the function is the following:
 *  - keep track if there is at least one location per PGP id that is not offline for too long
 *      -> hasRecentLocation
 *  - keep track of most recent location per PGP id that is offline for too long (and its time stamp)
 *      -> mostRecentLocation
 *      -> mostRecentTime
 *
 * When a location is found that is offline for too long the following points are checked from the top to the bottom:
 * 1) remove it when the PGP id has a location that is not offline for too long
 * 2) remove it when the PGP id has a more recent location
 * 3) keep it when it is the most recent location
 *      This location will possibly be removed when a more recent (but still offline for too long) is found
 */
bool p3PeerMgrIMPL::removeUnusedLocations()
{
	std::list<RsPeerId> toRemove;
	std::map<RsPgpId, rstime_t>   mostRecentTime;

	const rstime_t now = time(NULL);

	std::list<RsPgpId> pgpList ;

	if (!rsPeers->getGPGAcceptedList(pgpList))
		return false ;

	{
		RsStackMutex stack(mPeerMtx); /****** STACK LOCK MUTEX *******/

        // First put a sensible number in all PGP ids

        for(std::list<RsPgpId>::const_iterator it = pgpList.begin(); it != pgpList.end(); ++it)
            mostRecentTime[*it] = (rstime_t)0;

#ifdef PEER_DEBUG
		std::cerr << "p3PeerMgr::removeUnusedLocations()" << std::endl;
#endif
        // Then compute the most recently used location for all PGP ids

        for( std::map<RsPeerId, peerState>::iterator it = mFriendList.begin(); it != mFriendList.end(); ++it)
        {
            rstime_t& bst(mostRecentTime[it->second.gpg_id]) ;
            bst = std::max(bst,it->second.lastcontact) ;
        }

        // And remove all locations that are too old and also older than the most recent location. Doing this we're sure to always keep at least one location per PGP id.

        for( std::map<RsPeerId, peerState>::iterator it = mFriendList.begin(); it != mFriendList.end(); ++it)
        {
            if (now > it->second.lastcontact + RS_PEER_OFFLINE_DELETE && it->second.lastcontact < mostRecentTime[it->second.gpg_id])
                toRemove.push_back(it->first);
#ifdef PEER_DEBUG
            std::cerr << "Location " << it->first << " PGP id " << it->second.gpg_id << " last contact " << it->second.lastcontact << " remove: " << (now > it->second.lastcontact + RS_PEER_OFFLINE_DELETE)  << " most recent: " << mostRecentTime[it->second.gpg_id]
                      << ". Final result remove: " << (it->second.lastcontact < mostRecentTime[it->second.gpg_id] && now > it->second.lastcontact + RS_PEER_OFFLINE_DELETE )<< std::endl;
#endif
        }
	}

	for (std::list<RsPeerId>::iterator it = toRemove.begin(); it != toRemove.end(); ++it)
		removeFriend(*it, false) ;

	return true;
}

p3PeerMgr::~p3PeerMgr() = default;
