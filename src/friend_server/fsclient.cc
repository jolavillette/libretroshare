/*******************************************************************************
 * libretroshare/src/file_sharing: fsclient.cc                                 *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2021 by retroshare team <contact@retroshare.cc>            *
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
 ******************************************************************************/

#ifdef WINDOWS_SYS
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/tcp.h>
#endif

#include "pqi/pqithreadstreamer.h"
#include "retroshare/rspeers.h"

#include "fsclient.h"
#include "pqi/authgpg.h"
#include "pqi/authssl.h"
#include "pqi/pqifdbin.h"
#include "pqi/pqiproxy.h"
#include "pqi/pqinetwork.h"

#include <chrono>
#include <memory>

#define DEBUG_FSCLIENT

// A Tor circuit to a hidden service usually takes a few seconds, sometimes more than 30 s; past this, give up.
static const uint32_t FS_PROXY_CONNECT_TIMEOUT_MS = 60000;
static const uint32_t FS_RESPONSE_TIMEOUT_MS      = 15000;

namespace {

// Closes the socket when it goes out of scope, on every path.
struct SocketCloser
{
    explicit SocketCloser(int fd) : mFd(fd) {}
    ~SocketCloser() { if(mFd >= 0) unix_close(mFd); }
    int release() { int fd = mFd; mFd = -1; return fd; }

    int mFd;
};

// Connects to the Tor SOCKS proxy and asks it for a connection to the onion address. Returns the
// socket, non blocking, or -1. Gives up after timeout_ms: the proxy may never answer.
int connectThroughProxy(const std::string& onion_address, uint16_t port,
                        const std::string& proxy_address, uint16_t proxy_port, uint32_t timeout_ms,
                        const std::function<bool()>& should_stop = nullptr)
{
    int fd = unix_socket(PF_INET, SOCK_STREAM, 0);

    if(fd < 0)
    {
        RsErr() << "FriendServer client: cannot create a socket.";
        return -1;
    }
    SocketCloser closer(fd);

    int flags = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (char*)&flags, sizeof(flags));

    struct sockaddr_in proxy_addr;
    memset(&proxy_addr, 0, sizeof(proxy_addr));
    proxy_addr.sin_family = AF_INET;
    proxy_addr.sin_port = htons(proxy_port);
    proxy_addr.sin_addr.s_addr = inet_addr(proxy_address.c_str());

    if(connect(fd, (struct sockaddr *)&proxy_addr, sizeof(proxy_addr)) < 0)
    {
        RsErr() << "FriendServer client: cannot connect to the Tor proxy at " << proxy_address << ":" << proxy_port;
        return -1;
    }

    // The SOCKS negotiation returns 0 while it waits for the proxy, which needs a non blocking socket.
    unix_fcntl_nonblock(fd);

    pqiproxyconnection proxy;
    proxy.setRemoteAddress(onion_address);
    proxy.setRemotePort(port);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    for(;;)
    {
        int ret = proxy.proxy_negociate_connection(fd);

        if(ret == 1)
            return closer.release();

        if(ret < 0)
        {
            RsErr() << "FriendServer client: the Tor proxy could not reach " << onion_address << ":" << port;
            return -1;
        }
        if(std::chrono::steady_clock::now() >= deadline)
        {
            RsErr() << "FriendServer client: no connection to " << onion_address << ":" << port << " after " << timeout_ms << " ms.";
            return -1;
        }
        if(should_stop && should_stop())
            return -1;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

} // namespace

FsClient::~FsClient()
{
    for(RsItem *item: mIncomingItems)
        delete item;
}


bool FsClient::requestFriends(const std::string& address, uint16_t port,
                              const std::string& proxy_address, uint16_t proxy_port,
                              uint32_t reqs,
                              const std::map<RsPeerId,RsFriendServer::PeerFriendshipLevel>& already_received_peers,
                              std::map<RsPeerId,std::pair<std::string, RsFriendServer::PeerFriendshipLevel> >& friend_certificates,
                              FsClientErrorCode& error_code)
{
    // Send our own certificate to publish and expects response from the server, decrypts it and returns friend list.
    // The request carries our TLS certificate: the answer comes encrypted to its key, which the node has unlocked
    // while it runs. No PGP decryption, so no profile passphrase, and never a passphrase prompt from this thread.

    error_code = FsClientErrorCode::FS_CLIENT_NO_ERROR;
    RsFriendServerClientPublishTlsItem *pitem = new RsFriendServerClientPublishTlsItem();

    pitem->n_requested_friends = reqs;
    pitem->already_received_peers = already_received_peers;

    std::string pgp_base64_string,pgp_base64_checksum,short_invite;
    rsPeers->GetPGPBase64StringAndCheckSum(rsPeers->getGPGOwnId(),pgp_base64_string,pgp_base64_checksum);

    if(!rsPeers->getShortInvite(short_invite,RsPeerId(),RetroshareInviteFlags::RADIX_FORMAT | RetroshareInviteFlags::DNS))
    {
        RsErr() << "Cannot request own short invite! Something's very wrong." ;
        error_code = FsClientErrorCode::UNKNOWN_ERROR;
        return false;
    }

    pitem->pgp_public_key_b64 = pgp_base64_string;
    pitem->short_invite = short_invite;
    pitem->ssl_certificate = AuthSSL::instance().SaveOwnCertificateToString();

    if(pitem->ssl_certificate.empty())
    {
        RsErr() << "Cannot read own TLS certificate.";
        delete pitem;
        error_code = FsClientErrorCode::UNKNOWN_ERROR;
        return false;
    }

    std::list<RsItem*> response;

    if(!sendItem(address,port,proxy_address,proxy_port,pitem,response,error_code))
        return false;

    // now decode the response

    friend_certificates.clear();

    for(RsItem *raw_item:response)
    {
        std::unique_ptr<RsItem> item(raw_item);
        auto *encrypted_response_item = dynamic_cast<RsFriendServerEncryptedServerResponseItem*>(item.get());

        if(!encrypted_response_item)
        {
            RsErr() << "Received a response from the server that is not encrypted. Dropping that data." ;
            continue;
        }

        void *decrypted_raw = nullptr;
        int decrypted_len = 0;

        bool decrypted = AuthSSL::instance().decrypt(decrypted_raw,decrypted_len,encrypted_response_item->bin_data,encrypted_response_item->bin_len);

        std::unique_ptr<void,void(*)(void*)> decrypted_data(decrypted_raw,free);
        uint32_t decrypted_data_size = decrypted && decrypted_len > 0 ? decrypted_len : 0;

        if(!decrypted)
        {
            RsErr() << "Cannot decrypt incoming server response item. This is rather unexpected. Droping the data.";
            continue;
        }
        if(decrypted_data_size == 0)
        {
            RsErr() << "Decrypted incoming data is of length 0. This is rather unexpected. Droping the data.";
            continue;
        }

        std::unique_ptr<RsItem> decrypted_item(FsSerializer().deserialise(decrypted_data.get(),&decrypted_data_size));

        // Check that the item has the correct type.

        auto *response_item = dynamic_cast<RsFriendServerServerResponseItem*>(decrypted_item.get());

        if(!response_item)
        {
            RsErr() << "Decrypted server response item is not a RsFriendServerResponse item. Somethings's wrong is going on.";
            continue;
        }

        RsDbg() << "Response item contains:" << *response_item;

        handleServerResponse(response_item,friend_certificates);
    }
    return true;
}

void FsClient::handleServerResponse(RsFriendServerServerResponseItem *item,std::map<RsPeerId,std::pair<std::string,RsFriendServer::PeerFriendshipLevel> >& friend_certificates)
{
    RsDbg() << "Received a response item from server: " << (void*)item ;

    for(const auto& it:item->friend_invites)
    {
        RsPeerDetails det;
        uint32_t err_code;

        if(!rsPeers->parseShortInvite(it.first,det,err_code))
        {
            RsErr() << "Friend server sent a buggy short invite: " << it.first << ". Err_code=" << err_code << ". Skipping it." ;
            continue;
        }
        RsDbg() << "  New certificate: " << det.id ;
        friend_certificates[det.id] = it;
    }
}

bool FsClient::sendItem(const std::string& server_address,uint16_t server_port,
                        const std::string& proxy_address,uint16_t proxy_port,
                        RsFriendServerItem *item,std::list<RsItem*>& response,FsClientErrorCode& error_code)
{
    RsDbg() << "Sending item to friend server at \"" << server_address << ":" << server_port << " through proxy " << proxy_address << ":" << proxy_port;

    int fd = connectThroughProxy(server_address,server_port,proxy_address,proxy_port,FS_PROXY_CONNECT_TIMEOUT_MS,mShouldStop);

    if(fd < 0)
    {
        delete item;
        error_code = FsClientErrorCode::NO_CONNECTION;
        return false;
    }

    // Destroyed in reverse order: the streamer first, then the interface it uses, then the socket.
    // With BIN_FLAGS_NO_CLOSE the streamer neither deletes the interface nor closes the socket.

    SocketCloser closer(fd);

    FsSerializer *fss = new FsSerializer;
    RsSerialiser *rss = new RsSerialiser();	// deleted by ~pqistreamer()
    rss->addSerialType(fss);

    std::unique_ptr<RsFdBinInterface> bio(new RsFdBinInterface(fd,true));

    pqithreadstreamer p(this,rss,RsPeerId(),bio.get(),BIN_FLAGS_READABLE | BIN_FLAGS_WRITEABLE | BIN_FLAGS_NO_CLOSE);
    p.start();

    RsDbg() << "Sending item. size=" << fss->size(item) << ". Waiting for response..." ;

    // Now attempt to read and deserialize anything that comes back from that connexion until it gets closed by the server.

    uint32_t ss;
    p.SendItem(item,ss);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(FS_RESPONSE_TIMEOUT_MS);
    bool got_response = false;

    while(std::chrono::steady_clock::now() < deadline && !stopRequested())
    {
        p.tick(); // ticks bio

        RsItem *ritem = GetItem();

        if(ritem)
        {
            response.push_back(ritem);
#ifdef DEBUG_FSCLIENT
            RsDbg() << "Got a response item: " << *ritem;
#endif
            got_response = true;
            break;
        }
        else
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    p.fullstop();

    if(!got_response)
    {
        RsErr() << "FriendServer client: no answer from " << server_address << ":" << server_port << " within " << FS_RESPONSE_TIMEOUT_MS/1000 << " s.";
        error_code = FsClientErrorCode::NO_RESPONSE;
        return false;
    }
    return true;
}

bool FsClient::checkProxyConnection(const std::string& onion_address,uint16_t port,const std::string& proxy_address,uint16_t proxy_port,uint32_t timeout_ms)
{
    // Early check for server port and address syntax

    if(onion_address.length() != 62 || strcmp(onion_address.substr(56).c_str(),".onion"))
    {
        RsErr() << "Inconsistent onion address for friend server \"" << onion_address << "\"";
        return false;
    }
    if(port < 1025)
    {
        RsErr() << "Inconsistent (private) port " << port << " for friend server";
        return false;
    }

    int fd = connectThroughProxy(onion_address,port,proxy_address,proxy_port,timeout_ms);

    if(fd < 0)
        return false;

    unix_close(fd);
    return true;
}

// Called by the streamer thread, while the caller of sendItem() reads with GetItem().

bool FsClient::RecvItem(RsItem *item)
{
    RS_STACK_MUTEX(mIncomingMtx);
    mIncomingItems.push_back(item);
    return true;
}

RsItem *FsClient::GetItem()
{
    RS_STACK_MUTEX(mIncomingMtx);

    if(mIncomingItems.empty())
        return nullptr;

    RsItem *item = mIncomingItems.front();
    mIncomingItems.pop_front();

    return item;
}
