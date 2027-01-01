/*******************************************************************************
 * libretroshare/src/chat: distantchat.h                                       *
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

#pragma once

#include <chat/rschatitems.h>
#include <retroshare/rschats.h>
#include <retroshare/rsgxstunnel.h>
#include <util/rstime.h>

#include <map>
#include <set>

class RsGixs ;

static const uint32_t DISTANT_CHAT_AES_KEY_SIZE = 16 ;

/**
 * Public interface only uses DistandChatPeerId, but internally, this is
 * converted into a RsGxsTunnelId
 */
class DistantChatService: public RsGxsTunnelService::RsGxsTunnelClientService
{
public:
    DistantChatService() ;

    virtual void triggerConfigSave()=0 ;
    bool processLoadListItem(const RsItem *item) ;
    void addToSaveList(std::list<RsItem*>& list) const;
    
	/**
	 * Creates the invite if the public key of the distant peer is available.
	 * On success, stores the invite in the map above, so that we can respond
	 * to tunnel requests. */
	bool initiateDistantChatConnexion( const RsGxsId& to_gxs_id,
	                                   const RsGxsId &from_gxs_id,
	                                   DistantChatPeerId& dcpid,
	                                   uint32_t &error_code,
	                                   bool notify = true );
    bool closeDistantChatConnexion(const DistantChatPeerId &tunnel_id) ;

    /// Delay without a chat message after which the tunnel of an established
    /// conversation is closed, 0 to never do it.
    void setDistantChatIdlePause(uint32_t seconds) ;

    /// Closes the tunnels of the conversations idle for longer than that delay.
    /// Cheap, meant to be called from the chat service tick.
    void pauseIdleDistantChats() ;
    
    // Sets flags to only allow connexion from some people.
    
    uint32_t getDistantChatPermissionFlags() ;
    bool setDistantChatPermissionFlags(uint32_t flags) ;
    
    // Returns the status of a distant chat contact. The contact is defined by the tunnel id (turned into a DistantChatPeerId) because
    // each pair of talking GXS id needs to be treated separately
    
    virtual bool getDistantChatStatus(const DistantChatPeerId &tunnel_id, DistantChatPeerInfo& cinfo) ;

    // derived in p3ChatService, so as to pass down some info
    virtual void handleIncomingItem(RsItem *) = 0;
    virtual bool handleRecvChatMsgItem(RsChatMsgItem *& ci)=0 ;

    bool handleOutgoingItem(RsChatItem *) ;
    bool handleRecvItem(RsChatItem *) ;
    void handleRecvChatStatusItem(RsChatStatusItem *cs) ;

    // Receipts (RsChatReceiptItem). Delivered comes from the tunnel acknowledgement of every slice of a message, read
    // from the peer's READ item, which it sends only when its user allows it.

    void handleRecvChatReceiptItem(RsChatReceiptItem *item) ;
    void sendDistantChatReadReceipts(const DistantChatPeerId& dcpid,const std::vector<RsChatMsgRef>& msgs) ;
    bool getDistantChatReadReceipts() ;
    void setDistantChatReadReceipts(bool enabled) ;

    /// The id part of the RsChatMsgRef of a distant chat message, the same at both ends.
    static uint64_t makeMessageReceiptId(uint32_t send_time,const std::string& message) ;

private:
    struct DistantChatContact
    {
        RsGxsId from_id ;
        RsGxsId to_id ;
        rstime_t last_message = 0 ;	// last chat message sent or received, or the start of the conversation
        bool remotely_closed = false ;	// the peer closed the chat; the tunnel may still be up for other services
        bool paused = false ;		// this node closed the tunnel for idleness
    };
    // This maps contains the current peers to talk to with distant chat. A contact
    // stays here without a tunnel when the conversation is paused or when the peer
    // closed it: the next message sent in it asks for a new tunnel.
    //
    std::map<DistantChatPeerId, DistantChatContact> 	mDistantChatContacts ;		// current peers we can talk to

    // Permission handling
    
    uint32_t mDistantChatPermissions ;

    // Idle pause, see setDistantChatIdlePause()

    uint32_t mIdlePauseDelay = 0 ;
    rstime_t mLastIdleCheck = 0 ;

    // Overloaded from RsGxsTunnelClientService
    
public:
    virtual void connectToGxsTunnelService(RsGxsTunnelService *tunnel_service) ;
    
private:
	virtual bool acceptDataFromPeer(
	        const RsGxsId& gxs_id, const RsGxsTunnelId& tunnel_id,
	        bool am_I_client_side);
	virtual void notifyTunnelStatus(
	        const RsGxsTunnelId& tunnel_id, uint32_t tunnel_status);
	virtual void receiveData(
	        const RsGxsTunnelId& id, unsigned char* data, uint32_t data_size );

    // Utility functions.
    
    void markDistantChatAsClosed(const DistantChatPeerId& dcpid) ;

    // Receipts

    virtual void notifyDataDelivered(const RsGxsTunnelId& tunnel_id,const uint8_t *data,uint32_t data_size) override;
    void expectDelivery(const DistantChatPeerId& dcpid,const RsChatMsgRef& ref,const uint8_t *data,uint32_t data_size) ;
    void sendReceiptItem(const DistantChatPeerId& dcpid,uint8_t kind,uint32_t flags,const std::vector<RsChatMsgRef>& msgs) ;

    struct ReceiptPeer
    {
        bool knows_receipts = false ;	// the peer sent a HELLO
        bool sends_read = false ;		// and said it sends read receipts
        std::set<RsChatMsgRef> read_sent ;	// read receipts already sent to it
        std::set<RsChatMsgRef> read_waiting ;	// read before its HELLO came: sent when it comes
    };
    std::map<DistantChatPeerId,ReceiptPeer> mReceiptPeers ;

    struct PendingSlice
    {
        DistantChatPeerId dcpid ;
        RsChatMsgRef ref ;
        rstime_t sent ;
    };
    std::multimap<Sha1CheckSum,PendingSlice> mPendingSlices ;	// SHA1 of the bytes given to the tunnel -> their message
    std::map<std::pair<DistantChatPeerId,RsChatMsgRef>,uint32_t> mPendingSliceCounts ;	// slices not acknowledged yet
    rstime_t mLastPendingSlicesCleanup = 0 ;

    bool mSendReadReceipts = false ;

    RsGxsTunnelService *mGxsTunnels ;
    RsMutex mDistantChatMtx ;

    // Chats this node started (initiateDistantChatConnexion) and has not
    // closed: the only ones accepted without the permission check.
    std::set<DistantChatPeerId> mStartedChats ;

    // Last refusal sent on a tunnel this node opened, see acceptDataFromPeer()
    std::map<DistantChatPeerId,rstime_t> mClientSideRefusals ;
};
