/*******************************************************************************
 * libretroshare/src/chat: distantchat.h                                       *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2015 by Cyril Soler <csoler@users.sourceforge.net>                *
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

// Generic tunnel service
//
// Preconditions:
//	* the secured tunnel service takes care of:
//		- tunnel health: tunnels are kept alive using special items, re-openned when necessary, etc.
//		- transport: items are ACK-ed and re-sent if never received
//		- encryption: items are all encrypted and authenticated using PFS(DH)+HMAC(sha1)+AES(128)
//	* each tunnel is associated to a specific GXS id on both sides. Consequently, services that request tunnels from different IDs to a 
//		server for the same GXS id need to be handled correctly.
//	* client services must register to the secured tunnel service if they want to use it.
//	* multiple services can use the same tunnel. Items contain a service Id that is obtained when registering to the secured tunnel service.
//
// GUI
//	* the GUI should show for each tunnel:
//		- starting and ending GXS ids
//		- tunnel status (DH ok, closed from distant peer, locally closed, etc)
//		- amount of data that is transferred in the tunnel
//		- number of pending items (and total size)
//		- number ACKed items both ways.
//
//	  We can use an additional tab "Authenticated tunnels" in the statistics->turtle window for that purpose.
//
// Interaction with services:
//
//	Services request tunnels from a given GXS id and to a given GXS id. When ready, they get a handle (type = RsGxsTunnelId)
//
//	Services send data in the tunnel using the virtual peer id
//
//      Data is send to a service ID (could be any existing service ID). The endpoint of the tunnel must register each service, in order to
//	allow the data to be transmitted/sent from/to that service. Otherwise an error is issued.
//
// Encryption
//	* the whole tunnel traffic is encrypted using AES-128 with random IV
//	* a random key is established using DH key exchange for each connection (establishment of a new virtual peer)
//	* encrypted items are authenticated with HMAC(sha1). 
//	* DH public keys are the only chunks of data that travel un-encrypted along the tunnel. They are 
//        signed to avoid any MITM interactions. No time-stamp is used in DH exchange since a replay attack would not work.
//
// Algorithms
//
//	* we need two layers: the turtle layer, and the GXS id layer.
//		- for each pair of GXS ids talking, a single turtle tunnel is used
//		- that tunnel can be shared by multiple services using it.
//		- services are responsoble for asking tunnels and also droppping them when unused.
//		- at the turtle layer, the tunnel will be effectively closed only when no service uses it.
//	* IDs
//		TurtleVirtualPeerId:	
//			- Used by tunnel service for each turtle tunnel
//			- one virtual peer ID per GXS tunnel
//
//		GxsTunnelId:		
//			- one GxsTunnelId per couple of GXS ids. But we also need to allow multiple services to use the tunnel.
//			
//	* at the turtle layer:
//		- accept virtual peers from turtle tunnel service. The hash for that VP only depends on the server GXS id at server side, which is our
//			own ID at server side, and destination ID at client side. What happens if two different clients request to talk to the same GXS id? (same hash)
//			They should use different virtual peers, so it should be ok. 
//
//                 Turtle hash:   [ 0 ---------------15 16---19 ]
//                                      Destination      Random
//
//		    We Use 16 bytes to target the exact destination of the hash. The source part is just 4 arbitrary bytes that need to be different for all source
//                 IDs that come from the same peer, which is quite likely to be sufficient. The real source of the tunnel will make itself known when sending the 
//                 DH key.
//
//	* at the GXS layer
//		- we should be able to have as many tunnels as they are different couples of GXS ids to interact. That means the tunnel should be determined
//		 by a mix between our own GXS id and the GXS id we're talking to. That is what the TunnelVirtualPeer is.
//
//      
//	RequestTunnel(source_own_id,destination_id)                                                                                  -
//                            |                                                                                                  |
//                            +---------------------------> p3Turtle::monitorTunnels(  hash(destination_id)   )                  |
//                                                                            |                                                  |
//                                                                   [Turtle async work] -------------------+                    |   Turtle layer: one virtual peer id
//                                                                            |                             |                    |
//      handleTunnelRequest() <-----------------------------------------------+                             |                    |
//                |                                                                                         |                    |
//                +---------------- keep record in _gxs_tunnel_virtual_peer_id, initiate DH exchange        |                    -
//                                                                                                          |                    |
//      handleDHPublicKey()   <-----------------------------------------------------------------------------+                    |
//                |                                                                                                              |
//                +---------------- update _gxs_tunnel_contacts[ tunnel_hash = hash(own_id, destination_id) ]                    |   GxsTunnelId level
//                |                                                                                                              |
//                +---------------- notify client service that Peer(destination_id, tunnel_hash) is ready to talk to             |
//                                                                                                                               -

#include <atomic>

#include <turtle/turtleclientservice.h>
#include <pqi/pqiservicemonitor.h>
#include <retroshare/rsgxstunnel.h>
#include <services/p3service.h>
#include <gxstunnel/rsgxstunnelitems.h>

class RsGixs ;

static const uint32_t GXS_TUNNEL_AES_KEY_SIZE = 16 ;

class p3GxsTunnelService: public RsGxsTunnelService, public RsTurtleClientService, public p3Service, public pqiServiceMonitor
{
public:
    explicit p3GxsTunnelService(RsGixs *pids) ;

    /// The destination identity of a tunnel hash: its last 16 bytes are the
    /// identity in clear. A friend that spares a phone uses it too
    /// (p3MobileLink).
    static RsGxsId destinationGxsIdFromHash(const TurtleFileHash& sum) ;
    virtual void connectToTurtleRouter(p3turtle *) override;

    uint16_t serviceId() const override { return RS_SERVICE_TYPE_GXS_TUNNEL ; }

    // Creates the invite if the public key of the distant peer is available.
    // Om success, stores the invite in the map above, so that we can respond to tunnel requests.
    //
    virtual bool requestSecuredTunnel(const RsGxsId& to_id,const RsGxsId& from_id,RsGxsTunnelId& tunnel_id,uint32_t service_id,uint32_t& error_code) override ;
    virtual bool closeExistingTunnel(const RsGxsTunnelId &tunnel_id,uint32_t service_id) override ;
    virtual bool getTunnelsInfo(std::vector<GxsTunnelInfo>& infos) override ;
    virtual bool getTunnelInfo(const RsGxsTunnelId& tunnel_id,GxsTunnelInfo& info) override ;
    virtual bool sendData(const RsGxsTunnelId& tunnel_id,uint32_t service_id,const uint8_t *data,uint32_t size) override ;
    virtual bool registerClientService(uint32_t service_id,RsGxsTunnelClientService *service) override ;

    // derived from p3service
    
    virtual int tick() override;
    virtual RsServiceInfo getServiceInfo() override;

    // derived from pqiServiceMonitor, called when the turtle service of a friend connects or disconnects

    virtual void statusChange(const std::list<pqiServicePeer>& plist) override;
    
private:
    void flush() ;
    virtual void handleIncomingItem(const RsGxsTunnelId &tunnel_id, RsGxsTunnelItem *) ;
    
    struct ServiceClosing
    {
        rstime_t last_sent = 0 ;
        uint32_t times_sent = 0 ;
    };

    class GxsTunnelPeerInfo
    {
    public:
        GxsTunnelPeerInfo()
            : last_contact(0), last_keep_alive_sent(0), last_forced_dig(0), status(0), direction(0)
            , total_sent(0), total_received(0)
  #ifndef V07_NON_BACKWARD_COMPATIBLE_CHANGE_004
            , accepts_fast_turtle_items(false)
            , already_probed_for_fast_items(false)
  #endif
        {}

        rstime_t last_contact ; 		// used to keep track of working connexion
        rstime_t last_keep_alive_sent ;	// last time we sent a keep alive packet.
        rstime_t last_forced_dig ;	// last time turtle was asked to dig without waiting for its own period.

        uint32_t status ;                                     // info: do we have a tunnel ?
        RsPeerId virtual_peer_id;                             // the tunnel we send on, chosen by locked_selectVirtualPeer(). Keys live in GxsTunnelDHInfo.
        RsGxsId to_gxs_id;                                    // gxs id we're talking to
        RsGxsId own_gxs_id ;                                  // gxs id we're using to talk.
        RsTurtleGenericTunnelItem::Direction direction ;      // specifiec wether we are client(managing the tunnel) or server.
        TurtleFileHash hash ;                                 // hash that is last used. This is necessary for handling tunnel establishment
        std::set<uint32_t> client_services ;                  // services that used this tunnel
        std::map<uint32_t,ServiceClosing> closed_services ;   // services that left the tunnel, until the peer knows it
        std::map<uint64_t,rstime_t> received_data_prints ;    // list of recently received messages, to avoid duplicates. Kept for 20 mins at most.
        uint32_t total_sent ;                                 // total data sent to this peer
        uint32_t total_received ;                             // total data received by this peer
        bool told_down = false ;                              // the services were told TUNNEL_DN, and not CAN_TALK since
#ifndef V07_NON_BACKWARD_COMPATIBLE_CHANGE_004
        bool accepts_fast_turtle_items;                       // does the tunnel accept RsTurtleGenericFastDataItem type?
        bool already_probed_for_fast_items;                   // has the tunnel been probed already? If not, a fast item will be sent
#endif
    };

    class GxsTunnelDHInfo
    {
    public:
        GxsTunnelDHInfo() : dh(0), direction(0), status(0), last_dh_restart(0), dropped_packets(0), last_contact(0)
                          , own_dh_key_pending(false), peer_dh_item(NULL), peer_dh_item_ts(0)
        {
            memset(aes_key, 0, GXS_TUNNEL_AES_KEY_SIZE);
        }

        DH *dh ;
        unsigned char aes_key[GXS_TUNNEL_AES_KEY_SIZE] ; // key agreed on this tunnel. Valid once status is KEY_AVAILABLE.
        rstime_t last_contact ;         // when the key was agreed, then last time data was decrypted on this tunnel
        RsGxsId gxs_id ;
        RsGxsId own_gxs_id ;
        RsGxsTunnelId tunnel_id ; // this is a proxy, since we cna always recompute that from the two previous values.
        RsTurtleGenericTunnelItem::Direction direction ;
	uint32_t status ;
	TurtleFileHash hash ;
        rstime_t last_dh_restart ;      // throttles DH restarts triggered by undecryptable packets
        uint32_t dropped_packets ;      // undecryptable packets dropped since the last DH restart

        // Keys that are not in the identity cache yet are waited for across ticks, never by sleeping.
        bool own_dh_key_pending ;                   // our DH public key is not sent yet: the private key that signs it is being loaded
        RsGxsTunnelDHPublicKeyItem *peer_dh_item ;  // DH public key of the peer, kept while the key that signed it is being loaded
        rstime_t peer_dh_item_ts ;                  // when peer_dh_item was received
    };

    struct GxsTunnelData
    {
        RsGxsTunnelDataItem *data_item ;
        rstime_t    last_sending_attempt ;
    };
    
    // A tunnel status to tell to a service from tick(), off the mutex.
    struct StatusNotification
    {
        RsGxsTunnelId tunnel_id ;
        uint32_t service_id ;
        uint32_t tunnel_status ;
    };
    std::list<StatusNotification> mStatusNotifications ;

    void locked_queueStatusNotification(const RsGxsTunnelId& tunnel_id,uint32_t service_id,uint32_t tunnel_status) ;
    void sendStatusNotifications() ;

    // This maps contains the current peers to talk to with distant chat.
    //
    std::map<RsGxsTunnelId,GxsTunnelPeerInfo> 		_gxs_tunnel_contacts ;		// current peers we can talk to
    std::map<TurtleVirtualPeerId,GxsTunnelDHInfo>    	_gxs_tunnel_virtual_peer_ids ;	// current virtual peers. Used to figure out tunnels, etc.

    // List of items to be sent asap. Used to store items that we cannot pass directly to
    // sendTurtleData(), because of Mutex protection.

    std::map<uint64_t,GxsTunnelData> 		pendingGxsTunnelDataItems ;	// items that need provable transport and encryption
    std::list<RsGxsTunnelItem*> 		pendingGxsTunnelItems ;		// items that do not need provable transport, yet need encryption
    std::map<RsGxsTunnelItem*,TurtleVirtualPeerId> mAckTunnels ;	// connection ACKs waiting in pendingGxsTunnelItems, with the tunnel each one confirms
    std::list<RsGxsTunnelDHPublicKeyItem*> 	pendingDHItems ;		

    // Overloaded from RsTurtleClientService

    virtual bool handleTunnelRequest(const RsFileHash &hash,const RsPeerId& peer_id) override;
    virtual void receiveTurtleData(const RsTurtleGenericTunnelItem *item,const RsFileHash& hash,const RsPeerId& virtual_peer_id,RsTurtleGenericTunnelItem::Direction direction) override;
    void addVirtualPeer(const TurtleFileHash&, const TurtleVirtualPeerId&,RsTurtleGenericTunnelItem::Direction dir) override;
    void removeVirtualPeer(const TurtleFileHash&, const TurtleVirtualPeerId&) override;
    
    // session handling handles
    
    void startClientGxsTunnelConnection(const RsGxsId &to_gxs_id, const RsGxsId& from_gxs_id, uint32_t service_id, RsGxsTunnelId &tunnel_id) ;
    void locked_restartDHSession(const RsPeerId &virtual_peer_id, const RsGxsId &own_gxs_id) ;
    bool locked_selectVirtualPeer(const RsGxsTunnelId& tunnel_id, GxsTunnelPeerInfo& info) ;

    // utility functions

    static TurtleFileHash randomHashFromDestinationGxsId(const RsGxsId& destination) ;

    // Cryptography management
    
    // Both return false when the item is kept for a later attempt: the caller then must not delete it.
    bool handleRecvDHPublicKey(RsGxsTunnelDHPublicKeyItem *item) ;
    bool locked_handleRecvDHPublicKey(RsGxsTunnelDHPublicKeyItem *item) ;
    // Sends our DH public key, or leaves it pending when the private key that signs it is not loaded yet.
    void locked_trySendDHPublicKey(const RsPeerId& virtual_peer_id, GxsTunnelDHInfo& dhinfo) ;
    bool locked_sendDHPublicKey(const DH *dh, const RsGxsId& own_gxs_id, const RsPeerId& virtual_peer_id, bool& key_not_loaded) ;
    bool locked_initDHSessionKey(DH *&dh);
    bool locked_handshakeInProgress(const TurtleFileHash& hash) const ;
	uint64_t locked_getPacketCounter();

    TurtleVirtualPeerId virtualPeerIdFromHash(const TurtleFileHash& hash) ;	// ... and to a hash for p3turtle

    // item handling
    
    void handleRecvStatusItem(const RsGxsTunnelId& id,RsGxsTunnelStatusItem *item) ;
    void handleRecvTunnelDataItem(const RsGxsTunnelId& id,RsGxsTunnelDataItem *item) ;
    void handleRecvTunnelDataAckItem(const RsGxsTunnelId &id, RsGxsTunnelDataAckItem *item);
    
    // Comunication with Turtle service

    bool locked_sendEncryptedTunnelData(RsGxsTunnelItem *item) ;
    // Frees the data items of a tunnel that is being forgotten (no ACK can arrive any more).
    void locked_dropPendingData(const RsGxsTunnelId& tunnel_id) ;
    void locked_addService(GxsTunnelPeerInfo& info,uint32_t service_id) ;	// the service uses the tunnel, possibly again
    void locked_sendClosedServices(const RsGxsTunnelId& tunnel_id,GxsTunnelPeerInfo& info,rstime_t now) ;
    bool locked_sendClearTunnelData(RsGxsTunnelDHPublicKeyItem *item);	// this limits the usage to DH items. Others should be encrypted!
    
#ifndef V07_NON_BACKWARD_COMPATIBLE_CHANGE_004
    bool handleEncryptedData(const uint8_t *data_bytes, uint32_t data_size, const TurtleFileHash& hash, const RsPeerId& virtual_peer_id, bool accepts_fast_items) ;
#else
    bool handleEncryptedData(const uint8_t *data_bytes, uint32_t data_size, const TurtleFileHash& hash, const RsPeerId& virtual_peer_id) ;
#endif

    // local data
    
    p3turtle 	*mTurtle ;
    RsGixs 	*mGixs ;
    RsMutex  	 mGxsTunnelMtx ;
    
	uint64_t mCurrentPacketCounter ;

    std::atomic<rstime_t> mLastFriendConnection ;	// a friend that connects may bring a path to the peers we lost

    std::map<uint32_t,RsGxsTunnelClientService*> mRegisteredServices ;
    
    void debug_dump();

public:
	/// creates a unique tunnel ID from two GXS ids.
	static RsGxsTunnelId makeGxsTunnelId( const RsGxsId &own_id,
	                                      const RsGxsId &distant_id );
};

