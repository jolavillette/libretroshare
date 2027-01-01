/*******************************************************************************
 * libretroshare/src/chat: distantchat.cc                                      *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2014 by Cyril Soler <csoler@users.sourceforge.net>                *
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

#include <unistd.h>
#include <sstream>

#include "openssl/rand.h"
#include "openssl/dh.h"
#include "openssl/err.h"

#include "crypto/rsaes.h"
#include "util/rsmemory.h"
#include "util/rsprint.h"
#include "util/rsdir.h"

#include "rsitems/rsmsgitems.h"

#include "retroshare/rsidentity.h"
#include "retroshare/rsreputations.h"
#include "retroshare/rsiface.h"

#include "rsserver/p3face.h"
#include "services/p3idservice.h"
#include "gxs/gxssecurity.h"
#include "turtle/p3turtle.h"
#include "retroshare/rsids.h"
#include "distantchat.h"

//#define DEBUG_DISTANT_CHAT

#ifdef DEBUG_DISTANT_CHAT

#include <sys/time.h>

uint32_t msecs_of_day()
{
	timeval tv ;
	gettimeofday(&tv,NULL) ;
	return tv.tv_usec / 1000 ;
}
#define DISTANT_CHAT_DEBUG() std::cerr << time(NULL) << "." << std::setfill('0') << std::setw(3) << msecs_of_day() << " : DISTANT_CHAT : " << __FUNCTION__ << " : "
#endif

//static const uint32_t DISTANT_CHAT_KEEP_ALIVE_TIMEOUT = 6 ; // send keep alive packet so as to avoid tunnel breaks.

//static const uint32_t RS_DISTANT_CHAT_DH_STATUS_UNINITIALIZED = 0x0000 ;
//static const uint32_t RS_DISTANT_CHAT_DH_STATUS_HALF_KEY_DONE = 0x0001 ;
//static const uint32_t RS_DISTANT_CHAT_DH_STATUS_KEY_AVAILABLE = 0x0002 ;

static const uint32_t DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID = 0xa0001 ;
static const rstime_t DISTANT_CHAT_CLIENT_SIDE_REFUSAL_PERIOD = 60 ;

DistantChatService::DistantChatService() :
    // default: accept everyone
    mDistantChatPermissions(RS_DISTANT_CHAT_CONTACT_PERMISSION_FLAG_FILTER_NONE),
    mGxsTunnels(nullptr), mDistantChatMtx("distant chat") {}

void DistantChatService::connectToGxsTunnelService(RsGxsTunnelService *tr)
{
	mGxsTunnels = tr ;
	tr->registerClientService(DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID,this) ;
}

bool DistantChatService::handleOutgoingItem(RsChatItem *item)
{
    const DistantChatPeerId dcpid(item->PeerId()) ;
    const bool is_message = dynamic_cast<RsChatMsgItem*>(item) != nullptr ;
    RsGxsId to_id,from_id ;
    bool remotely_closed = false ;

    {
        RS_STACK_MUTEX(mDistantChatMtx) ;

        std::map<DistantChatPeerId,DistantChatContact>::iterator it=mDistantChatContacts.find(dcpid);

        if(it == mDistantChatContacts.end())
            return false ;

        if(is_message)
            it->second.last_message = time(NULL) ;

        to_id = it->second.to_id ;
        from_id = it->second.from_id ;
        remotely_closed = it->second.remotely_closed ;
    }

    // A conversation without a tunnel is paused, or the peer closed it. A message asks for a new tunnel and waits
    // in the tunnel service until it is there. Anything else (a typing notice) is not worth a tunnel.

    RsGxsTunnelService::GxsTunnelInfo tinfo ;
    bool tunnel_known = mGxsTunnels->getTunnelInfo(RsGxsTunnelId(dcpid),tinfo) ;

    // The tunnel service may still hold a contact that cannot bring a tunnel back: one the peer closed, or one made
    // by a tunnel the peer had dug and that is gone, for which this side asks for nothing. A message would wait in
    // it for ever. Requesting the tunnel registers this service on that contact, closing it then removes the
    // contact, and the request below starts a new one that this side digs for.

    if(is_message && tunnel_known && tinfo.tunnel_status != RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK
       && (tinfo.is_client_side || tinfo.tunnel_status == RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_REMOTELY_CLOSED))
    {
        RsGxsTunnelId stale_id ;
        uint32_t error_code = 0 ;

        mGxsTunnels->requestSecuredTunnel(to_id,from_id,stale_id,DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID,error_code) ;
        mGxsTunnels->closeExistingTunnel(RsGxsTunnelId(dcpid),DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID) ;

        tunnel_known = mGxsTunnels->getTunnelInfo(RsGxsTunnelId(dcpid),tinfo) ;
    }

    // The peer closed the chat but the tunnel is up for another service: this service has to join it again.

    if(!tunnel_known || remotely_closed)
    {
        if(!is_message)
            return true ;

        DistantChatPeerId new_dcpid ;
        uint32_t error_code = 0 ;

        if(!initiateDistantChatConnexion(to_id,from_id,new_dcpid,error_code,false))
        {
            std::cerr << "(EE) DistantChatService::handleOutgoingItem(): cannot ask for a new tunnel for conversation " << dcpid << ", error " << error_code << ". The message is not sent." << std::endl;
            return true ;
        }
    }

#ifdef CHAT_DEBUG
    DISTANT_CHAT_DEBUG() << "p3ChatService::handleOutgoingItem(): sending to " << item->PeerId() << ": interpreted as a distant chat virtual peer id." << std::endl;
#endif
    
    uint32_t size = RsChatSerialiser().size(item) ;
    RsTemporaryMemory mem(size) ;
    
    if(!RsChatSerialiser().serialise(item,mem,&size))
    {
        std::cerr << "(EE) serialisation error. Something's really wrong!" << std::endl;
        return false;
    }
#ifdef DEBUG_DISTANT_CHAT    
    DISTANT_CHAT_DEBUG() << "  sending: " << RsUtil::BinToHex(mem,size,100) << std::endl;
    DISTANT_CHAT_DEBUG() << "  size: " << std::dec << size << std::endl;
	DISTANT_CHAT_DEBUG() << "  hash: " << RsDirUtil::sha1sum(mem,size) << std::endl;
#endif
    
    RsChatMsgItem *msg_item = dynamic_cast<RsChatMsgItem*>(item) ;

    if(msg_item != NULL && msg_item->delivery_ref.id != 0)
        expectDelivery(DistantChatPeerId(item->PeerId()),msg_item->delivery_ref,mem,size) ;

    mGxsTunnels->sendData( RsGxsTunnelId(item->PeerId()),DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID,mem,size);
    return true;
}

void DistantChatService::handleRecvChatStatusItem(RsChatStatusItem *cs)
{
    if(cs->flags & RS_CHAT_FLAG_CONNEXION_REFUSED)
    {
#ifdef DEBUG_DISTANT_CHAT    
        DISTANT_CHAT_DEBUG() << "(II) Distant chat: received notification that peer refuses conversation." << std::endl;
#endif
        auto ev = std::make_shared<RsDistantChatEvent>();
        ev->mEventCode = RsDistantChatEventCode::TUNNEL_STATUS_CONNECTION_REFUSED;
        ev->mId = DistantChatPeerId(cs->PeerId()) ; // this has been turned into a distant chat peer id of the origin.
        rsEvents->postEvent(ev);
    }

    if(cs->flags & RS_CHAT_FLAG_CLOSING_DISTANT_CONNECTION)
        markDistantChatAsClosed(DistantChatPeerId(cs->PeerId())) ;

    // nothing more to do, because the decryption routing will update the last_contact time when decrypting.

    if(cs->flags & RS_CHAT_FLAG_KEEP_ALIVE)
        std::cerr << "DistantChatService::handleRecvChatStatusItem(): received keep alive packet for inactive chat! peerId=" << cs->PeerId() << std::endl;
}

bool DistantChatService::acceptDataFromPeer(const RsGxsId& gxs_id,const RsGxsTunnelId& tunnel_id,bool am_I_client_side)
{
    // A chat this node started is always accepted: the peer answers in it.
    // Every other chat gets the permission check, whichever side opened the
    // tunnel: the tunnel of two identities is shared by both directions and by
    // other services, so its direction says nothing about who started the chat.
    {
        RS_STACK_MUTEX(mDistantChatMtx) ;

        if(mStartedChats.find(DistantChatPeerId(tunnel_id)) != mStartedChats.end())
            return true ;
    }
    
    bool res = true ;

    if(mDistantChatPermissions & RS_DISTANT_CHAT_CONTACT_PERMISSION_FLAG_FILTER_NON_CONTACTS)
        res = (rsIdentity!=NULL) && rsIdentity->isARegularContact(gxs_id) ;
    
    if(mDistantChatPermissions & RS_DISTANT_CHAT_CONTACT_PERMISSION_FLAG_FILTER_EVERYBODY)
        res = false ;

    // An identity banned by us is refused whatever the permissions: its
    // messages are not passed on, as the "Your opinion" setting says.
    if( res && rsReputations &&
            rsReputations->overallReputationLevel(gxs_id) == RsReputationLevel::LOCALLY_NEGATIVE )
        res = false ;
    
    if(!res)
    {
        // On a tunnel this node opened, the refused data may be the peer's own
        // refusal, when neither side started the chat: answering every refusal
        // with another one would never end. From that side a refusal goes out
        // at most once a minute per tunnel.
        if(am_I_client_side)
        {
            RS_STACK_MUTEX(mDistantChatMtx) ;

            rstime_t now = time(NULL) ;

            for(auto it(mClientSideRefusals.begin());it!=mClientSideRefusals.end();)
                if(it->second + DISTANT_CHAT_CLIENT_SIDE_REFUSAL_PERIOD <= now)
                    it = mClientSideRefusals.erase(it) ;
                else
                    ++it ;

            if(!mClientSideRefusals.insert(std::make_pair(DistantChatPeerId(tunnel_id),now)).second)
                return false ;
        }

#ifdef DEBUG_DISTANT_CHAT    
	    DISTANT_CHAT_DEBUG() << "(II) refusing distant chat from peer " << gxs_id << ". Sending a notification back to tunnel " << tunnel_id << std::endl;
#endif
	    RsChatStatusItem *item = new RsChatStatusItem ;
	    item->flags = RS_CHAT_FLAG_CONNEXION_REFUSED ;
	    item->status_string.clear() ; // is not used yet! But could be set in GUI to some message (??).
	    item->PeerId(RsPeerId(tunnel_id)) ;

            // we do not use handleOutGoingItem() because there's no distant chat contact, as the chat is refused.
            
	    uint32_t size = RsChatSerialiser().size(item) ;
	    RsTemporaryMemory mem(size) ;

	    if(!RsChatSerialiser().serialise(item,mem,&size))
	    {
		    std::cerr << "(EE) serialisation error. Something's really wrong!" << std::endl;
		    return false;
	    }

#ifdef DEBUG_DISTANT_CHAT
	    DISTANT_CHAT_DEBUG() << "  sending: " << RsUtil::BinToHex(mem,size,100) << std::endl;
		DISTANT_CHAT_DEBUG() << "  size: " << std::dec << std::endl;
		DISTANT_CHAT_DEBUG() << "  hash: " << RsDirUtil::sha1sum(mem,size) << std::endl;
#endif

	    mGxsTunnels->sendData( RsGxsTunnelId(item->PeerId()),DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID,mem,size);
    }
    
    return res ;
}

void DistantChatService::notifyTunnelStatus( const RsGxsTunnelId& tunnel_id, uint32_t tunnel_status )
{
#ifdef DEBUG_DISTANT_CHAT    
    DISTANT_CHAT_DEBUG() << "DistantChatService::notifyTunnelStatus(): got notification " << std::hex << tunnel_status << std::dec << " for tunnel " << tunnel_id << std::endl;
#endif
    
    auto ev = std::make_shared<RsDistantChatEvent>();
    ev->mId = DistantChatPeerId(tunnel_id);

#warning TODO: I had to comment out calls to notifyPeerStatusChanged, which anyway looked misplaced here. Probably a hack.
    switch(tunnel_status)
    {
    default:
    case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_UNKNOWN: 		std::cerr << "(EE) don't know how to handle RS_GXS_TUNNEL_STATUS_UNKNOWN !" << std::endl;
                                        ev->mEventCode = RsDistantChatEventCode::TUNNEL_STATUS_UNKNOWN;
                                        break ;
        
    case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK:
                                        ev->mEventCode = RsDistantChatEventCode::TUNNEL_STATUS_CAN_TALK;
                                        break ;
                            
    case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_TUNNEL_DN:
                                        ev->mEventCode = RsDistantChatEventCode::TUNNEL_STATUS_TUNNEL_DN;
                                        break ;
        
    case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_REMOTELY_CLOSED:
                                        ev->mEventCode = RsDistantChatEventCode::TUNNEL_STATUS_REMOTELY_CLOSED;

                                        // The side that asked for the tunnel would dig a new one at once, and the keep
                                        // alive packets would flow again in a conversation the peer has just left.
                                        // Stop using the tunnel; the contact stays, so that a message sent later asks
                                        // for a new one.
                                        mGxsTunnels->closeExistingTunnel(tunnel_id,DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID) ;
                                        {
                                            RS_STACK_MUTEX(mDistantChatMtx) ;

                                            auto it = mDistantChatContacts.find(DistantChatPeerId(tunnel_id)) ;

                                            if(it != mDistantChatContacts.end())
                                            {
                                                it->second.paused = false ;
                                                it->second.remotely_closed = true ;
                                            }
                                        }
                                        break ;
    }

    rsEvents->postEvent(ev);

    // Each session of the tunnel starts with a HELLO: the peer may have changed node, version or setting meanwhile.

    if(tunnel_status == RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK)
        sendReceiptItem(DistantChatPeerId(tunnel_id),RS_CHAT_RECEIPT_KIND_HELLO,mSendReadReceipts ? RS_CHAT_RECEIPT_FLAG_SENDS_READ : 0,std::vector<RsChatMsgRef>()) ;
}

void DistantChatService::receiveData( const RsGxsTunnelId& tunnel_id, unsigned char* data, uint32_t data_size)
{
#ifdef DEBUG_DISTANT_CHAT    
    DISTANT_CHAT_DEBUG() << "DistantChatService::receiveData(): got data of size " << std::dec << data_size << " for tunnel " << tunnel_id << std::endl;
    DISTANT_CHAT_DEBUG() << "  received: " << RsUtil::BinToHex(data,data_size,100) << std::endl;
    DISTANT_CHAT_DEBUG() << "  hash: " << RsDirUtil::sha1sum(data,data_size) << std::endl;
    DISTANT_CHAT_DEBUG() << "  deserialising..." << std::endl;
#endif

    // always make the contact up to date. This is useful for server side, which doesn't know about the chat until it
    // receives the first item.
    {
	    RS_STACK_MUTEX(mDistantChatMtx) ;

	    RsGxsTunnelService::GxsTunnelInfo tinfo;
	    if(!mGxsTunnels->getTunnelInfo(tunnel_id,tinfo))
		    return ;

	    // Check if the data is accepted. We cannot prevent the creation of tunnels at the level of p3GxsTunnels, since tunnels are shared between services.
	    // however, 

	    DistantChatContact& contact(mDistantChatContacts[DistantChatPeerId(tunnel_id)]) ;

	    contact.to_id = tinfo.destination_gxs_id ;
	    contact.from_id = tinfo.source_gxs_id ;
	    contact.paused = false ;
	    contact.remotely_closed = false ;

	    if(contact.last_message == 0)
		    contact.last_message = time(NULL) ;
    }

    RsItem *item = RsChatSerialiser().deserialise(data,&data_size) ;
    free(data) ;	// the tunnel service handed the buffer over to us

    if(item != NULL)
    {
	    if(dynamic_cast<RsChatMsgItem*>(item) != nullptr)
	    {
		    RS_STACK_MUTEX(mDistantChatMtx) ;

		    auto it = mDistantChatContacts.find(DistantChatPeerId(tunnel_id)) ;

		    if(it != mDistantChatContacts.end())
			    it->second.last_message = time(NULL) ;
	    }

	    item->PeerId(RsPeerId(tunnel_id)) ;	// just in case, but normally this is already done.

	    handleIncomingItem(item) ;
    }
    else
	    std::cerr << "  (EE) item could not be deserialised!" << std::endl;
}

void DistantChatService::markDistantChatAsClosed(const DistantChatPeerId& dcpid)
{
	mGxsTunnels->closeExistingTunnel(
	            RsGxsTunnelId(dcpid), DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID );
    
    RS_STACK_MUTEX(mDistantChatMtx) ;
    
    std::map<DistantChatPeerId,DistantChatContact>::iterator it = mDistantChatContacts.find(dcpid) ;
    
    if(it != mDistantChatContacts.end())
        mDistantChatContacts.erase(it) ;

    // The peer closed it: a new chat from the peer is checked again.
    mStartedChats.erase(dcpid) ;
}

bool DistantChatService::initiateDistantChatConnexion(
        const RsGxsId& to_gxs_id, const RsGxsId& from_gxs_id,
        DistantChatPeerId& dcpid, uint32_t& error_code, bool notify )
{
    RsGxsTunnelId tunnel_id ;

    if(!mGxsTunnels->requestSecuredTunnel(to_gxs_id,from_gxs_id,tunnel_id,DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID,error_code))
	    return false ;

    // The peer's answers in this chat are accepted whatever the permissions.
    {
        RS_STACK_MUTEX(mDistantChatMtx) ;
        mStartedChats.insert(DistantChatPeerId(tunnel_id)) ;
    }

    dcpid = DistantChatPeerId(tunnel_id) ;

    {
        RS_STACK_MUTEX(mDistantChatMtx) ;

        DistantChatContact& dc_contact(mDistantChatContacts[dcpid]) ;

        dc_contact.from_id = from_gxs_id ;
        dc_contact.to_id = to_gxs_id ;
        dc_contact.last_message = time(NULL) ;
        dc_contact.paused = false ;
        dc_contact.remotely_closed = false ;
    }

    error_code = RS_DISTANT_CHAT_ERROR_NO_ERROR ;

	if(notify)
	{
		// Make a self message to raise the chat window
		RsChatMsgItem *item = new RsChatMsgItem;
		item->message = "[Starting distant chat. Please wait for secure tunnel";
		item->message += " to be established]";
		item->chatFlags = RS_CHAT_FLAG_PRIVATE;
		item->sendTime = time(NULL);
		item->PeerId(RsPeerId(tunnel_id));
		handleRecvChatMsgItem(item);
		delete item ;
	}

    return true ;
}

bool DistantChatService::getDistantChatStatus(const DistantChatPeerId& tunnel_id, DistantChatPeerInfo& cinfo) 
{
	RS_STACK_MUTEX(mDistantChatMtx);

	RsGxsTunnelService::GxsTunnelInfo tinfo;

	if(!mGxsTunnels->getTunnelInfo(RsGxsTunnelId(tunnel_id),tinfo))
	{
		// No tunnel. The conversation is still known when this node paused it or when the peer closed it.

		auto it = mDistantChatContacts.find(tunnel_id) ;

		if(it == mDistantChatContacts.end())
			return false;

		cinfo.to_id = it->second.to_id;
		cinfo.own_id = it->second.from_id;
		cinfo.pending_items = 0;
		cinfo.peer_id = tunnel_id;
		cinfo.status = it->second.paused ? RS_DISTANT_CHAT_STATUS_PAUSED : RS_DISTANT_CHAT_STATUS_REMOTELY_CLOSED;

		return true;
	}

	cinfo.to_id  = tinfo.destination_gxs_id;
	cinfo.own_id = tinfo.source_gxs_id;

	auto cit = mDistantChatContacts.find(tunnel_id) ;
	const bool remotely_closed = cit != mDistantChatContacts.end() && cit->second.remotely_closed ;
    cinfo.pending_items = tinfo.pending_data_packets;
	cinfo.peer_id = tunnel_id;

	switch(tinfo.tunnel_status)
	{
	case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK :       cinfo.status = RS_DISTANT_CHAT_STATUS_CAN_TALK; break;
	case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_TUNNEL_DN:       cinfo.status = RS_DISTANT_CHAT_STATUS_TUNNEL_DN; break;
	case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_REMOTELY_CLOSED: cinfo.status = RS_DISTANT_CHAT_STATUS_REMOTELY_CLOSED; break;
	case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_UNKNOWN:
	default:
		cinfo.status = RS_DISTANT_CHAT_STATUS_UNKNOWN; break;
	}

	if(remotely_closed)	// the tunnel only stays up for other services
		cinfo.status = RS_DISTANT_CHAT_STATUS_REMOTELY_CLOSED;

	return true;
}

bool DistantChatService::closeDistantChatConnexion(const DistantChatPeerId &tunnel_id)
{
    // The contact has to go with the tunnel: the entry in mDistantChatContacts
    // is the core's record of an open conversation -- handleOutgoingItem()
    // accepts outgoing items for as long as it is there -- and
    // markDistantChatAsClosed(), the remote-close path, removes it. Nothing
    // removed it when we closed the conversation ourselves.

    bool tunnel_closed = mGxsTunnels->closeExistingTunnel(
                RsGxsTunnelId(tunnel_id), DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID );

    bool contact_removed = false;
    {
        RS_STACK_MUTEX(mDistantChatMtx) ;

        auto it = mDistantChatContacts.find(tunnel_id) ;

        if(it != mDistantChatContacts.end())
        {
            mDistantChatContacts.erase(it) ;
            contact_removed = true ;
        }

        // A new chat from the peer is checked again.
        mStartedChats.erase(tunnel_id) ;
    }

    // The two can disagree in one direction only: p3GxsTunnelService prunes
    // remotely-closed tunnels on its own after 20s, so the tunnel may already
    // be gone while the contact is still registered. The converse -- a closed
    // tunnel with no contact -- is an anomaly.
    if(tunnel_closed && !contact_removed)
        std::cerr << "(EE) closeDistantChatConnexion(): tunnel " << tunnel_id << " was closed, but no distant chat contact was registered for it." << std::endl;

    // Answering true whatever happened made every client -- the chat window,
    // the web UI, any JSON API caller -- report a conversation as closed when
    // nothing had been closed at all, the tunnel having died on its own before.

    bool closed = tunnel_closed || contact_removed ;

    // The client that asked for the close knows about it; the others do not,
    // and a conversation closed from the web UI stayed open in the desktop
    // chat window. Polling cannot fix that: once the tunnel is gone,
    // getDistantChatStatus() answers the same false for a conversation the
    // peer closed (where the window should stay open) and for one we closed
    // from another client (where it should go). Only an explicit event tells
    // them apart, so post it here -- and every client of this core drops the
    // conversation at the same time.
    if(closed && rsEvents)
    {
        auto ev = std::make_shared<RsDistantChatEvent>();
        ev->mEventCode = RsDistantChatEventCode::TUNNEL_STATUS_LOCALLY_CLOSED;
        ev->mId = tunnel_id;
        rsEvents->postEvent(ev);
    }

    return closed ;
}

void DistantChatService::setDistantChatIdlePause(uint32_t seconds)
{
    RS_STACK_MUTEX(mDistantChatMtx) ;

    mIdlePauseDelay = seconds ;
    mLastIdleCheck = 0 ;
}

void DistantChatService::pauseIdleDistantChats()
{
    static const rstime_t IDLE_CHECK_PERIOD = 30 ;

    std::vector<DistantChatPeerId> idle ;
    {
        RS_STACK_MUTEX(mDistantChatMtx) ;

        if(mIdlePauseDelay == 0)
            return ;

        rstime_t now = time(NULL) ;

        if(now < mLastIdleCheck + IDLE_CHECK_PERIOD)
            return ;

        mLastIdleCheck = now ;

        for(auto it(mDistantChatContacts.begin());it!=mDistantChatContacts.end();++it)
            if(!it->second.paused && it->second.last_message + (rstime_t)mIdlePauseDelay < now)
                idle.push_back(it->first) ;
    }

    for(const DistantChatPeerId& dcpid: idle)
    {
        // Only an established tunnel sends keep alive packets. One still being dug may carry a message that waits
        // for it: it is left alone.

        RsGxsTunnelService::GxsTunnelInfo tinfo ;

        if(!mGxsTunnels->getTunnelInfo(RsGxsTunnelId(dcpid),tinfo) || tinfo.tunnel_status != RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK)
            continue ;

        if(!mGxsTunnels->closeExistingTunnel(RsGxsTunnelId(dcpid),DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID))
            continue ;

        {
            RS_STACK_MUTEX(mDistantChatMtx) ;

            auto it = mDistantChatContacts.find(dcpid) ;

            if(it != mDistantChatContacts.end())
                it->second.paused = true ;
        }

        if(rsEvents)
        {
            auto ev = std::make_shared<RsDistantChatEvent>();
            ev->mEventCode = RsDistantChatEventCode::TUNNEL_STATUS_PAUSED;
            ev->mId = dcpid;
            rsEvents->postEvent(ev);
        }
    }
}

uint32_t DistantChatService::getDistantChatPermissionFlags()
{
    return mDistantChatPermissions ;
}
bool DistantChatService::setDistantChatPermissionFlags(uint32_t flags)
{
    if(mDistantChatPermissions != flags)
    {
    mDistantChatPermissions = flags ;
#ifdef DEBUG_DISTANT_CHAT    
    DISTANT_CHAT_DEBUG() << "(II) Changing distant chat permissions to " << flags << ". Existing openned chats will however remain active until closed" << std::endl;
#endif
    triggerConfigSave() ;
    }
    
    return true ;
}

void DistantChatService::addToSaveList(std::list<RsItem*>& list) const
{
	/* Save permission flags */

	RsConfigKeyValueSet *vitem = new RsConfigKeyValueSet ;
	RsTlvKeyValue kv;
	kv.key = "DISTANT_CHAT_PERMISSION_FLAGS" ;
	kv.value = RsUtil::NumberToString(mDistantChatPermissions) ;
    
	vitem->tlvkvs.pairs.push_back(kv) ;

	list.push_back(vitem) ;

	// A set of its own: processLoadListItem() stops at the first key it knows in a set.

	RsConfigKeyValueSet *ritem = new RsConfigKeyValueSet ;
	RsTlvKeyValue rkv;
	rkv.key = "DISTANT_CHAT_SEND_READ_RECEIPTS" ;
	rkv.value = mSendReadReceipts ? "1" : "0" ;

	ritem->tlvkvs.pairs.push_back(rkv) ;

	list.push_back(ritem) ;
}
bool DistantChatService::processLoadListItem(const RsItem *item)
{
	const RsConfigKeyValueSet *vitem = NULL ;

	if(NULL != (vitem = dynamic_cast<const RsConfigKeyValueSet*>(item)))
		for(std::list<RsTlvKeyValue>::const_iterator kit = vitem->tlvkvs.pairs.begin(); kit != vitem->tlvkvs.pairs.end(); ++kit) 
		{
			if(kit->key == "DISTANT_CHAT_SEND_READ_RECEIPTS")
			{
				mSendReadReceipts = (kit->value == "1") ;
				return true;
			}

			if(kit->key == "DISTANT_CHAT_PERMISSION_FLAGS")
			{
#ifdef DEBUG_DISTANT_CHAT
				DISTANT_CHAT_DEBUG() << "Loaded distant chat permission flags: " << kit->value << std::endl ;
#endif
				if (!kit->value.empty())
				{
					std::istringstream is(kit->value) ;

					uint32_t tmp ;
					is >> tmp ;

					if(tmp < 3)
						mDistantChatPermissions = tmp ;
					else
						std::cerr << "(EE) Invalid value read for DistantChatPermission flags in config: " << tmp << std::endl;
				}

				return true;
			}
		}

	return false ;
}


//===================================================================================================================//
//                                                     Receipts                                                      //
//===================================================================================================================//

// A message sent and never acknowledged (conversation closed, peer gone) is forgotten after that long.
static const rstime_t DISTANT_CHAT_PENDING_SLICE_MAX_AGE = 3*86400 ;
static const rstime_t DISTANT_CHAT_PENDING_SLICE_CLEANUP_PERIOD = 3600 ;
static const size_t   DISTANT_CHAT_MAX_READ_SENT_PER_PEER = 10000 ;

/*static*/ uint64_t DistantChatService::makeMessageReceiptId(uint32_t send_time,const std::string& message)
{
    std::vector<uint8_t> buf(4 + message.size()) ;

    buf[0] = (send_time >> 24) & 0xff ;
    buf[1] = (send_time >> 16) & 0xff ;
    buf[2] = (send_time >>  8) & 0xff ;
    buf[3] =  send_time        & 0xff ;

    if(!message.empty())
        memcpy(buf.data()+4,message.data(),message.size()) ;

    Sha1CheckSum h = RsDirUtil::sha1sum(buf.data(),buf.size()) ;

    uint64_t id = 0 ;
    for(int i=0;i<8;++i)
        id = (id << 8) | h.toByteArray()[i] ;

    return id ;
}

void DistantChatService::expectDelivery(const DistantChatPeerId& dcpid,const RsChatMsgRef& ref,const uint8_t *data,uint32_t data_size)
{
    Sha1CheckSum h = RsDirUtil::sha1sum(data,data_size) ;
    rstime_t now = time(NULL) ;

    RS_STACK_MUTEX(mDistantChatMtx) ;

    if(mLastPendingSlicesCleanup + DISTANT_CHAT_PENDING_SLICE_CLEANUP_PERIOD < now)
    {
        mLastPendingSlicesCleanup = now ;

        for(auto it(mPendingSlices.begin());it!=mPendingSlices.end();)
            if(it->second.sent + DISTANT_CHAT_PENDING_SLICE_MAX_AGE < now)
            {
                mPendingSliceCounts.erase(std::make_pair(it->second.dcpid,it->second.ref)) ;
                it = mPendingSlices.erase(it) ;
            }
            else
                ++it ;
    }

    PendingSlice ps ;
    ps.dcpid = dcpid ;
    ps.ref = ref ;
    ps.sent = now ;

    mPendingSlices.insert(std::make_pair(h,ps)) ;
    ++mPendingSliceCounts[std::make_pair(dcpid,ref)] ;
}

void DistantChatService::notifyDataDelivered(const RsGxsTunnelId& tunnel_id,const uint8_t *data,uint32_t data_size)
{
    DistantChatPeerId dcpid(tunnel_id) ;
    Sha1CheckSum h = RsDirUtil::sha1sum(data,data_size) ;
    RsChatMsgRef ref ;
    bool delivered = false ;

    {
        RS_STACK_MUTEX(mDistantChatMtx) ;

        auto range = mPendingSlices.equal_range(h) ;

        for(auto it(range.first);it!=range.second;++it)
            if(it->second.dcpid == dcpid)
            {
                ref = it->second.ref ;
                mPendingSlices.erase(it) ;

                auto cit = mPendingSliceCounts.find(std::make_pair(dcpid,ref)) ;

                if(cit != mPendingSliceCounts.end() && --cit->second == 0)
                {
                    mPendingSliceCounts.erase(cit) ;
                    delivered = true ;
                }
                break ;
            }
    }

    if(delivered && rsEvents)
    {
        auto ev = std::make_shared<RsChatReceiptEvent>();
        ev->mChatId = ChatId(dcpid) ;
        ev->mKind = RsChatReceiptKind::DELIVERED ;
        ev->mMsgs.push_back(ref) ;
        rsEvents->postEvent(ev) ;
    }
}

// Sent straight to the tunnel service, not through handleOutgoingItem(): a receipt is not worth a new tunnel.

void DistantChatService::sendReceiptItem(const DistantChatPeerId& dcpid,uint8_t kind,uint32_t flags,const std::vector<RsChatMsgRef>& msgs)
{
    size_t start = 0 ;

    do
    {
        RsChatReceiptItem item ;
        item.kind = kind ;
        item.flags = flags ;
        item.PeerId(RsPeerId(dcpid)) ;

        for(size_t i=start;i<msgs.size() && i<start+RS_CHAT_RECEIPT_MAX_MSGS;++i)
            item.msgs.push_back(msgs[i]) ;

        start += RS_CHAT_RECEIPT_MAX_MSGS ;

        uint32_t size = RsChatSerialiser().size(&item) ;
        std::vector<uint8_t> mem(size) ;

        if(!RsChatSerialiser().serialise(&item,mem.data(),&size))
        {
            std::cerr << "(EE) DistantChatService::sendReceiptItem(): serialisation error." << std::endl;
            return ;
        }

        mGxsTunnels->sendData(RsGxsTunnelId(dcpid),DISTANT_CHAT_GXS_TUNNEL_SERVICE_ID,mem.data(),size) ;
    }
    while(start < msgs.size()) ;
}

void DistantChatService::handleRecvChatReceiptItem(RsChatReceiptItem *item)
{
    if(item == NULL)
        return ;

    DistantChatPeerId dcpid(item->PeerId()) ;
    RsGxsId own_id ;

    {
        RS_STACK_MUTEX(mDistantChatMtx) ;

        auto it = mDistantChatContacts.find(dcpid) ;

        if(it == mDistantChatContacts.end())	// not a distant chat: a receipt from a friend node means nothing
            return ;

        own_id = it->second.from_id ;
    }

    if(item->version < 1)
        return ;

    auto ev = std::make_shared<RsChatReceiptEvent>();
    ev->mChatId = ChatId(dcpid) ;

    switch(item->kind)
    {
    case RS_CHAT_RECEIPT_KIND_HELLO:
    {
        bool sends_read = (item->flags & RS_CHAT_RECEIPT_FLAG_SENDS_READ) ;
        bool send_read = false ;
        std::vector<RsChatMsgRef> read_waiting ;

        {
            RS_STACK_MUTEX(mDistantChatMtx) ;

            ReceiptPeer& peer(mReceiptPeers[dcpid]) ;
            peer.knows_receipts = true ;
            peer.sends_read = sends_read ;
            read_waiting.assign(peer.read_waiting.begin(),peer.read_waiting.end()) ;
            peer.read_waiting.clear() ;
            send_read = mSendReadReceipts ;
        }

        // The other end may not have seen the tunnel open (the side it was opened to is not always told), so a HELLO
        // is answered, and the answer is not.

        if(!(item->flags & RS_CHAT_RECEIPT_FLAG_REPLY))
            sendReceiptItem(dcpid,RS_CHAT_RECEIPT_KIND_HELLO,RS_CHAT_RECEIPT_FLAG_REPLY | (send_read ? RS_CHAT_RECEIPT_FLAG_SENDS_READ : 0),std::vector<RsChatMsgRef>()) ;

        // A message typed before the tunnel was up is sent before the HELLO, and may be read before it comes.

        if(!read_waiting.empty())
            sendDistantChatReadReceipts(dcpid,read_waiting) ;

        ev->mKind = RsChatReceiptKind::PEER_CAPABILITIES ;
        ev->mPeerSendsReadReceipts = sends_read ;
    }
        break ;

    case RS_CHAT_RECEIPT_KIND_DELIVERED:
    case RS_CHAT_RECEIPT_KIND_READ:

        ev->mKind = (item->kind == RS_CHAT_RECEIPT_KIND_READ) ? RsChatReceiptKind::READ : RsChatReceiptKind::DELIVERED ;

        for(const RsChatMsgRef& ref: item->msgs)
            if(ref.author == own_id)	// only messages this node wrote
                ev->mMsgs.push_back(ref) ;

        if(ev->mMsgs.empty())
            return ;
        break ;

    default:	// a kind from a later version
        return ;
    }

    if(rsEvents)
        rsEvents->postEvent(ev) ;
}

void DistantChatService::sendDistantChatReadReceipts(const DistantChatPeerId& dcpid,const std::vector<RsChatMsgRef>& msgs)
{
    std::vector<RsChatMsgRef> to_send ;

    {
        RS_STACK_MUTEX(mDistantChatMtx) ;

        if(!mSendReadReceipts)
            return ;

        auto cit = mDistantChatContacts.find(dcpid) ;
        auto pit = mReceiptPeers.find(dcpid) ;

        if(cit != mDistantChatContacts.end() && (pit == mReceiptPeers.end() || !pit->second.knows_receipts))
        {
            // No HELLO from the peer yet: keep them until it comes, the caller reports each message once.

            std::set<RsChatMsgRef>& waiting(mReceiptPeers[dcpid].read_waiting) ;

            for(const RsChatMsgRef& ref: msgs)
                if(ref.id != 0 && ref.author == cit->second.to_id && waiting.size() < DISTANT_CHAT_MAX_READ_SENT_PER_PEER)
                    waiting.insert(ref) ;

            return ;
        }

        if(cit == mDistantChatContacts.end() || cit->second.remotely_closed || pit == mReceiptPeers.end() || !pit->second.knows_receipts)
            return ;

        ReceiptPeer& peer(pit->second) ;

        if(peer.read_sent.size() > DISTANT_CHAT_MAX_READ_SENT_PER_PEER)
            peer.read_sent.clear() ;

        for(const RsChatMsgRef& ref: msgs)
            if(ref.id != 0 && ref.author == cit->second.to_id && peer.read_sent.insert(ref).second)	// the peer's messages, once
                to_send.push_back(ref) ;
    }

    if(!to_send.empty())
        sendReceiptItem(dcpid,RS_CHAT_RECEIPT_KIND_READ,0,to_send) ;
}

bool DistantChatService::getDistantChatReadReceipts()
{
    RS_STACK_MUTEX(mDistantChatMtx) ;
    return mSendReadReceipts ;
}

void DistantChatService::setDistantChatReadReceipts(bool enabled)
{
    std::vector<DistantChatPeerId> peers ;

    {
        RS_STACK_MUTEX(mDistantChatMtx) ;

        if(mSendReadReceipts == enabled)
            return ;

        mSendReadReceipts = enabled ;

        for(auto it(mDistantChatContacts.begin());it!=mDistantChatContacts.end();++it)
            if(!it->second.remotely_closed)
                peers.push_back(it->first) ;
    }

    triggerConfigSave() ;

    // Tell the open conversations, so that their peers know whether to expect read receipts.

    for(const DistantChatPeerId& dcpid: peers)
    {
        RsGxsTunnelService::GxsTunnelInfo tinfo ;

        if(mGxsTunnels->getTunnelInfo(RsGxsTunnelId(dcpid),tinfo) && tinfo.tunnel_status == RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK)
            sendReceiptItem(dcpid,RS_CHAT_RECEIPT_KIND_HELLO,RS_CHAT_RECEIPT_FLAG_REPLY | (enabled ? RS_CHAT_RECEIPT_FLAG_SENDS_READ : 0),std::vector<RsChatMsgRef>()) ;
    }
}
