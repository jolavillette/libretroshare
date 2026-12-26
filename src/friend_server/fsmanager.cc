#include <cmath>
#include <cstdlib>
#include "fsmanager.h"
#include "fsclient.h"
#include "rsitems/rsconfigitems.h"

// #define DEBUG_FS_MANAGER 1

// rsFriendServer is defined in rsinit.cc, also in builds without the client: the JSON API refers to it.

static const rstime_t MIN_DELAY_BETWEEN_FS_REQUESTS =   30;
static const rstime_t MAX_DELAY_BETWEEN_FS_REQUESTS = 3600;

// When the server has no new peer to hand, the delay doubles up to this. A newcomer is introduced to a node
// at that node's next request, so this is also how long a newcomer may wait for it (8 min was too long).
// It must stay below the time after which the server forgets an idle client (600 s).
static const rstime_t MAX_DELAY_WHEN_NOTHING_NEW    =  120;
static const uint32_t DEFAULT_FRIENDS_TO_REQUEST    =   10;

static const uint32_t FRIENDS_TO_REQUEST_EVERYBODY     = 1000;
static const rstime_t DELAY_BETWEEN_REQUESTS_EVERYBODY =   10;

static const uint16_t    DEFAULT_FRIEND_SERVER_PORT = 9878;

// Configuration keys. A received peer is saved as "<ssl id> <level> <short invite>".
static const std::string KEY_SERVER_ADDRESS     = "FRIEND_SERVER_ONION_ADDRESS";
static const std::string KEY_SERVER_PORT        = "FRIEND_SERVER_ONION_PORT";
static const std::string KEY_FRIENDS_TO_REQUEST = "FRIEND_SERVER_FRIENDS_TO_REQUEST";
static const std::string KEY_AUTO_ADD_FRIENDS   = "FRIEND_SERVER_AUTO_ADD_FRIENDS";
static const std::string KEY_RECEIVED_PEER      = "FRIEND_SERVER_RECEIVED_PEER";
static const std::string KEY_ENABLED            = "FRIEND_SERVER_ENABLED";

// A build can name its friend server, "<onion address>:<port>" (CMake RS_EFS_SERVER). The manager then uses
// it until the user sets another, and is on by default.
#ifdef RS_EFS_DEFAULT_SERVER
static const std::string DEFAULT_FRIEND_SERVER = RS_EFS_DEFAULT_SERVER;
#else
static const std::string DEFAULT_FRIEND_SERVER;
#endif

FriendServerManager::FriendServerManager() : fsMgrMtx("FriendServerManager")
{
    mLastFriendReqestCampain = 0;
    mEmptyAnswers = 0;
    mLastRequestFailed = false;
    mFriendsToRequest = DEFAULT_FRIENDS_TO_REQUEST;
    mServerPort = DEFAULT_FRIEND_SERVER_PORT;
    mAutoAddFriends = true;
    mStatus = RsFriendServerStatus::OFFLINE;
    mEnabled = false;

    size_t colon = DEFAULT_FRIEND_SERVER.rfind(':');

    if(colon != std::string::npos)
    {
        unsigned long port = strtoul(DEFAULT_FRIEND_SERVER.c_str()+colon+1,nullptr,10);

        if(colon > 0 && port > 1024 && port < 65536)
        {
            mServerAddress = DEFAULT_FRIEND_SERVER.substr(0,colon);
            mServerPort = static_cast<uint16_t>(port);
            mEnabled = true;
        }
    }
}
void FriendServerManager::startServer()
{
    {
        RS_STACK_MUTEX(fsMgrMtx);
        mEnabled = true;
    }
    IndicateConfigChanged();

    if(!isRunning())
    {
        std::cerr << "Starting Friend Server Manager." << std::endl;
        RsTickingThread::start() ;
    }
}
void FriendServerManager::stopServer()
{
    {
        RS_STACK_MUTEX(fsMgrMtx);
        mEnabled = false;
    }
    IndicateConfigChanged();

    if(isRunning() && !shouldStop())
    {
        std::cerr << "Stopping Friend Server Manager." << std::endl;
        RsTickingThread::askForStop() ;
    }
}

bool FriendServerManager::isEnabled()
{
    RS_STACK_MUTEX(fsMgrMtx);
    return mEnabled;
}

bool FriendServerManager::hasProfilePassphrase()
{
    // The answers are encrypted to the node's TLS key: the profile passphrase is not needed any more.
    return true;
}

void FriendServerManager::startIfEnabled()
{
    {
        RS_STACK_MUTEX(fsMgrMtx);

        if(!mEnabled)
            return;

        if(mServerAddress.empty())
        {
            RsInfo() << "Friend server: on, but no server address. Not started.";
            return;
        }
    }
    if(!isRunning())
    {
        RsInfo() << "Friend server: starting, server " << friendsServerAddress() << ":" << friendsServerPort();
        RsTickingThread::start() ;
    }
}

bool FriendServerManager::checkServerAddress(const std::string& addr,uint16_t port, uint32_t timeout_ms)
{
    uint16_t rs_tor_port;
    std::string rs_tor_addr;
    uint32_t flags;

    rsPeers->getProxyServer(RS_HIDDEN_TYPE_TOR,rs_tor_addr,rs_tor_port,flags);

    return FsClient::checkProxyConnection(addr,port,rs_tor_addr,rs_tor_port,timeout_ms);
}

void FriendServerManager::setProfilePassphrase(const std::string&)
{
    // Not needed any more (answers encrypted to the TLS key): not kept, so the passphrase stays out of memory.
}

void FriendServerManager::setServerAddress(const std::string& addr,uint16_t port)
{
    {
        RS_STACK_MUTEX(fsMgrMtx);
        mServerAddress = addr;
        mServerPort = port;
    }
    IndicateConfigChanged();
}
void FriendServerManager::setFriendsToRequest(uint32_t n)
{
    {
        RS_STACK_MUTEX(fsMgrMtx);
        mFriendsToRequest = n;
    }
    IndicateConfigChanged();
}
void FriendServerManager::setAutoAddFriends(bool b)
{
    {
        RS_STACK_MUTEX(fsMgrMtx);
        mAutoAddFriends = b;
    }
    IndicateConfigChanged();
}

uint32_t FriendServerManager::friendsToRequest()
{
    RS_STACK_MUTEX(fsMgrMtx);
    return mFriendsToRequest;
}
uint16_t FriendServerManager::friendsServerPort()
{
    RS_STACK_MUTEX(fsMgrMtx);
    return mServerPort;
}
std::string FriendServerManager::friendsServerAddress()
{
    RS_STACK_MUTEX(fsMgrMtx);
    return mServerAddress;
}
bool FriendServerManager::autoAddFriends() const
{
    RS_STACK_MUTEX(fsMgrMtx);
    return mAutoAddFriends;
}

void FriendServerManager::threadTick()
{
#ifdef DEBUG_FS_MANAGER
    std::cerr << "Ticking FriendServerManager..." << std::endl;
#endif
    std::this_thread::sleep_for(std::chrono::seconds(2));

    std::string server_address;
    uint16_t server_port;
    uint32_t friends_to_request;
    bool auto_add_friends;
    std::map<RsPeerId,std::pair<std::string,PeerFriendshipLevel> > received_peers;

    {
        RS_STACK_MUTEX(fsMgrMtx);
        server_address     = mServerAddress;
        server_port        = mServerPort;
        friends_to_request = mFriendsToRequest;
        auto_add_friends   = mAutoAddFriends;
        received_peers     = mAlreadyReceivedPeers;
    }

    if(server_address.empty())
    {
        updateStatus(RsFriendServerStatus::OFFLINE);
        return;
    }

    // Our invite must carry our onion address, or the peers it is handed to can never reach us. The
    // front end sets it once Tor has published our hidden service, after the manager has started.

    RsPeerDetails own_details;

    if(!rsPeers->getPeerDetails(rsPeers->getOwnId(),own_details) || own_details.hiddenNodeAddress.empty())
        return;

    // Enough friends already: nothing to ask for until one goes away.

    std::vector<RsPgpId> friends;
    rsPeers->getPgpFriendList(friends);

    if(friends_to_request == 0 || friends.size() >= friends_to_request)
        return;

    // Log-scale interpolation of the delay between two requests: much longer when the number of
    // friends is close to the wanted number.
    //   Delay for 0 friends:   30 secs.
    //   Delay for 1 friends:   30 secs.
    //   Delay for 2 friends:   32 secs.
    //   Delay for 3 friends:   35 secs.
    //   Delay for 4 friends:   44 secs.
    //   Delay for 5 friends:   66 secs.
    //   Delay for 6 friends:  121 secs.
    //   Delay for 7 friends:  258 secs.
    //   Delay for 8 friends:  603 secs.
    //   Delay for 9 friends: 1466 secs.

    double s = (friends_to_request - friends.size())/(double)friends_to_request;
    rstime_t delay_for_request = MIN_DELAY_BETWEEN_FS_REQUESTS + (int)floor(exp(-1*s + log(MAX_DELAY_BETWEEN_FS_REQUESTS)*(1.0-s)));

    // A small network: every node with few friends asked every 30 s forever, though the server had nobody new.
    rstime_t backoff = MIN_DELAY_BETWEEN_FS_REQUESTS << std::min(mEmptyAnswers,4u);
    delay_for_request = std::max(delay_for_request,std::min(backoff,MAX_DELAY_WHEN_NOTHING_NEW));

    // A node set to take everybody (a bridge): a newcomer waits until this node has accepted it.
    if(friends_to_request >= FRIENDS_TO_REQUEST_EVERYBODY)
        delay_for_request = DELAY_BETWEEN_REQUESTS_EVERYBODY;

    // A request that failed (a Tor circuit may take long to build) is tried again soon.
    if(mLastRequestFailed)
        delay_for_request = std::min(delay_for_request,MIN_DELAY_BETWEEN_FS_REQUESTS);

    rstime_t now = time(nullptr);

    if(mLastFriendReqestCampain + delay_for_request >= now)
        return;

    mLastFriendReqestCampain = now;

    RsDbg() << "FriendServerManager: " << friends.size() << " friends, " << friends_to_request - friends.size()
            << " more wanted. Requesting new friends to the friend server (next request in at least " << delay_for_request << " s).";

    // get current proxy port and address from RS Tor proxy

    uint16_t rs_tor_port;
    std::string rs_tor_addr;
    uint32_t flags;

    rsPeers->getProxyServer(RS_HIDDEN_TYPE_TOR,rs_tor_addr,rs_tor_port,flags);

    std::map<RsPeerId,PeerFriendshipLevel> already_received_peers;

    for(auto& it:received_peers)
    {
        RsPeerDetails det;
        PeerFriendshipLevel lev;

        if(!rsPeers->getPeerDetails(it.first,det) || !det.accept_connection)
            lev = PeerFriendshipLevel::HAS_KEY;
        else
            lev = PeerFriendshipLevel::HAS_ACCEPTED_KEY;

        already_received_peers[it.first] = lev;
    }

    std::map<RsPeerId,std::pair<std::string,PeerFriendshipLevel> > friend_certificates;
    FsClient::FsClientErrorCode error_code = FsClient::FsClientErrorCode::FS_CLIENT_NO_ERROR;

    if(!FsClient([this]() { return shouldStop(); }).requestFriends(server_address,          // blocking call
                                  server_port,
                                  rs_tor_addr,
                                  rs_tor_port,
                                  friends_to_request,
                                  already_received_peers,
                                  friend_certificates,
                                  error_code))
    {
        if(error_code == FsClient::FsClientErrorCode::NO_CONNECTION || error_code == FsClient::FsClientErrorCode::NO_RESPONSE)
            updateStatus(RsFriendServerStatus::OFFLINE);

        mLastRequestFailed = true;
        return;
    };

    mLastRequestFailed = false;
    updateStatus(RsFriendServerStatus::ONLINE);

    if(!friend_certificates.empty())
        RsDbg() << "The following list of friend certificates came from FriendServer:";
    else
        RsDbg() << "No friend certificates came from FriendServer.";

    std::list<RsPeerId> lst;
    rsPeers->getFriendList(lst);
    std::set<RsPeerId> friend_locations_set(lst.begin(),lst.end());
    bool changed = false;
    bool new_peer = false;

    for(const auto& invite:friend_certificates)
    {
        RsPeerDetails det;
        uint32_t err_code;

        if(!rsPeers->parseShortInvite(invite.second.first,det,err_code))
        {
            RsErr() << "Parsing error " << err_code << " in invite \"" << invite.first << "\"";
            continue;
        }

        {
            RS_STACK_MUTEX(fsMgrMtx);
            auto& p(mAlreadyReceivedPeers[det.id]);

            if(p != invite.second)
                changed = true;

            p = invite.second;
        }

        if(friend_locations_set.find(det.id) != friend_locations_set.end())
        {
            RsDbg() << "    Kwn -- Distant status: " << static_cast<int>(invite.second.second) << " " << det.gpg_id << " " << det.id << " " << det.dyndns;
            continue;
        }

        changed = true;
        new_peer = true;

        RsDbg() << "    New -- Distant status: " << static_cast<int>(invite.second.second) << " " << det.gpg_id << " " << det.id << " " << det.dyndns;

        // Received before and no longer a friend: the user removed it.
        if(auto_add_friends && received_peers.find(det.id) == received_peers.end())
            rsPeers->addSslOnlyFriend(det.id,det.gpg_id,det);
    }

    mEmptyAnswers = new_peer? 0 : mEmptyAnswers+1;

    if(changed)
    {
        // A new peer is saved at once, as the friend list is: lost in a crash, a friend that the user removed would come back.
        IndicateConfigChanged(new_peer? RsConfigMgr::CheckPriority::SAVE_NOW : RsConfigMgr::CheckPriority::SAVE_WHEN_CLOSING);

        auto ev = std::make_shared<RsFriendServerEvent>();
        ev->mFriendServerEventType = RsFriendServerEventCode::PEER_INFO_CHANGED;
        rsEvents->postEvent(ev);
    }
}

void FriendServerManager::updateStatus(RsFriendServerStatus new_status)
{
    if(new_status != mStatus)
    {
        auto ev = std::make_shared<RsFriendServerEvent>();
        ev->mFriendServerStatus = new_status;
        ev->mFriendServerEventType = RsFriendServerEventCode::FRIEND_SERVER_STATUS_CHANGED;
        rsEvents->postEvent(ev);
    }
    mStatus = new_status;
}

std::map<RsPeerId,RsFriendServer::RsFsPeerInfo> FriendServerManager::getPeersInfo()
{
    std::map<RsPeerId,std::pair<std::string,PeerFriendshipLevel> > received_peers;
    {
        RS_STACK_MUTEX(fsMgrMtx);
        received_peers = mAlreadyReceivedPeers;
    }

    std::map<RsPeerId,RsFsPeerInfo> res;

    for(const auto& it:received_peers)
    {
        RsFsPeerInfo info;

        info.mInvite = it.second.first;
        info.mPeerLevel = it.second.second;

        RsPeerDetails det;

        if(!rsPeers->getPeerDetails(it.first,det) || !det.accept_connection)
            info.mOwnLevel = PeerFriendshipLevel::HAS_KEY;
        else
            info.mOwnLevel = PeerFriendshipLevel::HAS_ACCEPTED_KEY;

        res[it.first] = info;
    }
    return res;
}

void FriendServerManager::allowPeer(const RsPeerId& pid)
{
    std::string invite;
    {
        RS_STACK_MUTEX(fsMgrMtx);
        auto fit = mAlreadyReceivedPeers.find(pid);

        if(fit == mAlreadyReceivedPeers.end())
        {
            RsErr() << "FriendServerManager: unknown peer " << pid ;
            return;
        }
        invite = fit->second.first;
    }
    RsPeerDetails det;
    uint32_t err_code;

    if(!rsPeers->parseShortInvite(invite,det,err_code))
    {
        RsErr() << "Unexpected parsing error in short invite received by the friend server. Err_code=" << err_code ;
        return;
    }
    RsDbg() << "Allowing peer " << pid << ": making friend." ;

    rsPeers->addSslOnlyFriend(det.id,det.gpg_id,det);
}

bool FriendServerManager::loadList(std::list<RsItem*>& items)
{
    RS_STACK_MUTEX(fsMgrMtx) ;

    for(const auto item:items)
    {
        RsConfigKeyValueSet *vitem = dynamic_cast<RsConfigKeyValueSet*>(item);

        if(vitem)
            for(const auto& v:vitem->tlvkvs.pairs)
            {
                if(v.key == KEY_SERVER_ADDRESS)
                    mServerAddress = std::string(v.value);

                else if(v.key == KEY_SERVER_PORT)
                {
                    // Older versions saved the port as a single character: it does not parse, the default stays.
                    char *end = nullptr;
                    unsigned long port = strtoul(v.value.c_str(),&end,10);

                    if(end != v.value.c_str() && *end == 0 && port > 0 && port < 65536)
                        mServerPort = static_cast<uint16_t>(port);
                }
                else if(v.key == KEY_FRIENDS_TO_REQUEST)
                {
                    char *end = nullptr;
                    unsigned long n = strtoul(v.value.c_str(),&end,10);

                    if(end != v.value.c_str() && *end == 0)
                        mFriendsToRequest = static_cast<uint32_t>(n);
                }
                else if(v.key == KEY_AUTO_ADD_FRIENDS)
                    mAutoAddFriends = (v.value == "1");

                else if(v.key == KEY_ENABLED)
                    mEnabled = (v.value == "1");

                else if(v.key == KEY_RECEIVED_PEER)
                {
                    size_t sp1 = v.value.find(' ');
                    size_t sp2 = (sp1 == std::string::npos)? std::string::npos : v.value.find(' ',sp1+1);

                    if(sp2 == std::string::npos)
                        continue;

                    RsPeerId pid(v.value.substr(0,sp1));
                    int level = atoi(v.value.substr(sp1+1,sp2-sp1-1).c_str());

                    if(pid.isNull() || level < static_cast<int>(PeerFriendshipLevel::UNKNOWN) || level > static_cast<int>(PeerFriendshipLevel::HAS_ACCEPTED_KEY))
                        continue;

                    mAlreadyReceivedPeers[pid] = std::make_pair(v.value.substr(sp2+1),static_cast<PeerFriendshipLevel>(level));
                }
            }
        delete item;
    }

    items.clear() ;
    return true ;
}

bool FriendServerManager::saveList(bool& cleanup,std::list<RsItem*>& items)
{
    RS_STACK_MUTEX(fsMgrMtx) ;
    RsConfigKeyValueSet *vitem = new RsConfigKeyValueSet ;

    auto add = [vitem](const std::string& key,const std::string& value)
    {
        RsTlvKeyValue kv;
        kv.key = key;
        kv.value = value;
        vitem->tlvkvs.pairs.push_back(kv);
    };

    add(KEY_SERVER_ADDRESS,mServerAddress);
    add(KEY_SERVER_PORT,std::to_string(mServerPort));
    add(KEY_FRIENDS_TO_REQUEST,std::to_string(mFriendsToRequest));
    add(KEY_AUTO_ADD_FRIENDS,mAutoAddFriends? "1" : "0");
    add(KEY_ENABLED,mEnabled? "1" : "0");

    for(const auto& it:mAlreadyReceivedPeers)
        add(KEY_RECEIVED_PEER,it.first.toStdString() + " " + std::to_string(static_cast<int>(it.second.second)) + " " + it.second.first);

    items.push_back(vitem);

    cleanup = true;
    return true;
}

RsSerialiser *FriendServerManager::setupSerialiser()
{
    RsSerialiser *rss = new RsSerialiser ;
    rss->addSerialType(new RsGeneralConfigSerialiser());

    return rss ;
}
