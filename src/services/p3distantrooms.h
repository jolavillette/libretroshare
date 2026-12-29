/*******************************************************************************
 * libretroshare/src/services: p3distantrooms.h                                *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2026 by Retroshare Team <contact@retroshare.cc>                   *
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

#include <atomic>
#include <list>
#include <map>
#include <memory>
#include <vector>

#include "pqi/p3cfgmgr.h"
#include "retroshare/rsdistantrooms.h"
#include "retroshare/rsgxstunnel.h"
#include "services/distantroomrouter.h"
#include "services/distantroomstate.h"
#include "util/rsthreads.h"

class p3IdService;
class RsGixs;
class RsIdentity;

/**
 * Distant rooms service: room logic, persistence (distantrooms.cfg) and the
 * GXS tunnel client. The routing is in a DistantRoomRouter (v0: star).
 *
 * Protocol between a member and the conductor:
 *  - a member hands over its own items only (JOIN, LEAVE, messages, and the
 *    events its role allows); the conductor checks them, appends events to the
 *    log, and passes everything on to the other members;
 *  - a member applies events only as the conductor sends them back, so that
 *    every log has the conductor's order;
 *  - HELLO carries what the sender holds (log length, last event, highest
 *    counter per author). The conductor answers a member's HELLO with what the
 *    member lacks, then its own HELLO, which tells the member which of its
 *    items arrived. A member sends HELLO when its link comes up and every
 *    HELLO period, and sends again the items not confirmed for a whole period.
 *  - the conductor keeps messages for the retention of the policy: an absent
 *    member gets them when it comes back, through HELLO.
 *
 * Mesh room (no conductor): every member checks every item, keeps it, and
 * passes a new one on to the members it links to (the router chooses them),
 * except the one it came from; a copy of an item already held is dropped
 * before its signature is checked. Neighbours send each other HELLO when
 * their link comes up and every HELLO period, with the heads of their log and
 * the recent message counters per author, and answer with what the other
 * lacks. A periodic HELLO names only the authors whose messages changed
 * lately, but one in FULL_HELLO_EVERY. A member's own events take effect at
 * once and spread the same way. An invitee links to the contacts of its
 * invitation, gets the log from them, applies its own JOIN once it holds the
 * INVITE, and joins the rings.
 *
 * Presence: every member announces itself each presence period with a signed
 * item that spreads like a message (the latest one per author is kept and
 * passed on, older copies are dropped unchecked); a link that comes up gets
 * the announces heard lately. The rings join the members heard of within the
 * presence TTL, so that nobody digs tunnels toward the members who are away.
 *
 * Leaving: a member's LEAVE waits in its outbox, as its JOIN did, and goes out
 * on its links and again every HELLO period, until it comes back from another
 * node (the host, or a mesh neighbour) and takes effect here; then the room is
 * forgotten. The room is gone from the API as soon as it is left. A node that
 * holds a LEAVE sends a copy coming from its author back to it, and answers its
 * HELLO with the log up to it.
 *
 * Closing: the owner who leaves closes the room with a CLOSE event. Members
 * keep the room read only and drop their links; the host, or in a mesh room
 * every member (links others open are served, none is asked for), hands the
 * CLOSE to the members who come back, for a week. The owner's node keeps the
 * room hidden that long; a host then deletes the room identity.
 *
 * Threads: the tunnel callbacks only queue; one thread of the service does
 * the work. Calls to the tunnel service are made without the service mutex.
 */
class p3DistantRooms : public RsDistantRooms,
                       public RsGxsTunnelService::RsGxsTunnelClientService,
                       public p3Config, public RsTickingThread
{
public:
	/// Client service id of the rooms in GXS tunnels (distant chat: 0xa0001, VOIP: 0xa0002).
	static const uint32_t GXS_TUNNEL_SERVICE_ID = 0xa0003;

	explicit p3DistantRooms(p3IdService* identities);
	~p3DistantRooms() override;

	/* RsDistantRooms */
	bool createRoom( const std::string& name, const RsGxsId& ownerId,
	                 const RsDistantRoomPolicy& policy, RsDistantRoomId& roomId ) override;
	bool inviteToRoom( const RsDistantRoomId& roomId, const RsGxsId& inviteeId,
	                   std::string& invitation ) override;
	bool joinRoom(const std::string& invitation, RsDistantRoomId& roomId) override;
	bool joinPublicRoom( const std::string& invitation, const RsGxsId& ownId,
	                     RsDistantRoomId& roomId ) override;
	bool sendRoomMessage( const RsDistantRoomId& roomId, const std::string& text,
	                      uint64_t& counter ) override;
	bool getRoomMessages( const RsDistantRoomId& roomId, rstime_t sinceRecvTimeMs,
	                      std::vector<RsDistantRoomMessage>& messages ) override;
	bool getRooms(std::vector<RsDistantRoomId>& roomIds) override;
	bool getRoomInfo(const RsDistantRoomId& roomId, RsDistantRoomInfo& info) override;
	bool setRoomPolicy(const RsDistantRoomId& roomId, const RsDistantRoomPolicy& policy) override;
	bool setMemberRole( const RsDistantRoomId& roomId, const RsGxsId& memberId,
	                    RsDistantRoomRole role ) override;
	bool expelMember(const RsDistantRoomId& roomId, const RsGxsId& memberId) override;
	bool leaveRoom(const RsDistantRoomId& roomId) override;
	bool eraseRoomHistory(const RsDistantRoomId& roomId) override;
	bool getRoomStats(RsDistantRoomStats& stats) override;
	bool getRoomsRevision(uint64_t& revision) override;
	bool injectRoomItem( const RsDistantRoomId& roomId, const RsGxsId& fromId,
	                     const std::string& itemBase64 ) override;
	bool getLastRoomItem(const RsDistantRoomId& roomId, std::string& itemBase64) override;
	bool setRoomTimeScale(uint32_t factor) override;

	/* RsGxsTunnelClientService */
	void notifyTunnelStatus(const RsGxsTunnelId& tunnelId, uint32_t status) override;
	void receiveData(const RsGxsTunnelId& tunnelId, unsigned char* data, uint32_t size) override;
	void connectToGxsTunnelService(RsGxsTunnelService* tunnels) override;
	bool acceptDataFromPeer( const RsGxsId& gxsId, const RsGxsTunnelId& tunnelId,
	                         bool amIClientSide ) override;

	/* RsTickingThread */
	void threadTick() override;

protected:
	/* p3Config */
	RsSerialiser* setupSerialiser() override;
	bool saveList(bool& cleanup, std::list<RsItem*>& items) override;
	bool loadList(std::list<RsItem*>& items) override;

private:
	struct StoredMsg
	{
		RsDistantRoomBlob blob;		/// as received; mTime = reception, ms
		RsDistantRoomMessage msg;
	};

	struct Pending
	{
		RsGxsId from;
		std::vector<uint8_t> bytes;
		uint64_t sinceMs = 0;
	};

	struct Room
	{
		explicit Room(const RsDistantRoomId& id) : state(id) {}

		DistantRoomState state;
		bool isConductor = false;
		std::string name;			/// from the creation or the invitation
		RsGxsId ownId;				/// identity this node uses in the room
		RsGxsId conductorId;		/// from the creation or the invitation
		RsTlvPublicRSAKey conductorKey;
		uint64_t ownCounter = 0;	/// last counter of ownId, events and messages
		uint64_t savedCounter = 0;	/// ownCounter as the configuration file holds it
		std::vector<StoredMsg> messages;
		/// member: own items not confirmed; mTime = last sent, 0 = never sent
		std::vector<RsDistantRoomBlob> outbox;
		/// member: items that wait for an event not arrived yet
		std::vector<Pending> pending;
		uint64_t lastHelloMs = 0;	/// member: last HELLO sent

		/// from the creation or the invitation; then the log says it
		RsDistantRoomRouting routing = RsDistantRoomRouting::HOSTED;
		/// mesh: members to link to until our JOIN takes effect
		std::vector<RsGxsId> contacts;
		/// mesh: last HELLO sent to a neighbour out of turn, because it held more
		std::map<RsGxsId, uint64_t> helloAnsweredMs;
		/// mesh: HELLO periods so far; one in FULL_HELLO_EVERY is full
		uint32_t helloRounds = 0;
		/// mesh: when the messages held of each author last changed
		std::map<RsGxsId, uint64_t> authorChangedMs;

		struct Presence
		{
			uint64_t seq = 0;		/// of the latest announce
			uint64_t heardMs = 0;	/// when it came, our clock
			std::vector<uint8_t> bytes;
		};
		/// mesh: latest presence announce of each member, ours included
		std::map<RsGxsId, Presence> presence;
		uint64_t nextPresenceMs = 0;	/// mesh: our next announce
		/// mesh: the members online the router has
		std::vector<RsGxsId> presentRouted;

		/// when we left the room, ms; 0: we are in it. Kept until another node
		/// holds our LEAVE, hidden from the API.
		uint64_t leftAtMs = 0;
	};

	struct Incoming
	{
		RsGxsTunnelId tunnel;
		bool isStatus = false;
		uint32_t status = 0;
		std::vector<uint8_t> bytes;
	};

	using Verdict = DistantRoomState::Verdict;

	/* Called without the mutex. */
	bool ensureOwnKey(const RsGxsId& id);
	/// Takes the mutex: our node starts to join the room of the invitation.
	bool joinWith( const RsDistantRoomInvitationItem& invitation, const RsGxsId& ownId,
	               RsDistantRoomId& roomId );
	bool ownIdOf(const RsDistantRoomId& roomId, RsGxsId& ownId);
	void flushWork();

	/* Called with the mutex. */
	Room* findRoom(const RsDistantRoomId& roomId);
	/// as the API sees it: nullptr for a room we left
	Room* openRoom(const RsDistantRoomId& roomId);
	/// the room an item on a link of these rooms is for, nullptr if none
	Room* roomOfItem(const std::vector<RsDistantRoomId>& roomIds, const std::vector<uint8_t>& bytes);
	DistantRoomRoute routeOf(const Room& room) const;
	static bool isMesh(const Room& room);
	/// mesh: an identity this node exchanges the room's items with
	static bool meshPeer(const Room& room, const RsGxsId& id);
	bool sign(RsItem* item, RsTlvKeySignature& signature, const RsGxsId& id);
	bool makeEvent(Room& room, RsDistantRoomEventItem& ev, std::vector<uint8_t>& bytes);
	bool submitOwnEvent(Room& room, RsDistantRoomEventItem& ev, Sha1CheckSum* hash = nullptr);
	void storeMessage(Room& room, const RsDistantRoomMsgItem& msg, const std::vector<uint8_t>& bytes, uint64_t nowMs);
	/// members but us and the two given
	std::vector<RsGxsId> recipients(const Room& room, const RsGxsId& except, const RsGxsId& except2 = RsGxsId()) const;
	/// from: the member it came from in a mesh room, not sent back to it
	void forwardEvent(Room& room, const RsDistantRoomEventItem& ev, const std::vector<uint8_t>& bytes, const RsGxsId& from = RsGxsId());
	void forwardMessage(Room& room, const RsGxsId& author, const std::vector<uint8_t>& bytes, const RsGxsId& from = RsGxsId());
	/// mesh: what follows an event that took effect here
	void meshEventApplied(Room& room);
	void receiveForRoom(Room& room, const RsGxsId& from, const std::vector<uint8_t>& bytes);
	/// false: the item waits for an earlier event (member side, mayDefer only)
	bool handleItem(Room& room, const RsGxsId& from, const std::vector<uint8_t>& bytes, bool firstTry, bool mayDefer);
	bool handleEvent(Room& room, const RsGxsId& from, const RsDistantRoomEventItem& ev, const std::vector<uint8_t>& bytes, bool mayDefer);
	bool handleMessage(Room& room, const RsGxsId& from, const RsDistantRoomMsgItem& msg, const std::vector<uint8_t>& bytes, bool mayDefer);
	void handleHello(Room& room, const RsGxsId& from, const RsDistantRoomHelloItem& hello);
	bool handlePresence(Room& room, const RsGxsId& from, const RsDistantRoomPresenceItem& p, const std::vector<uint8_t>& bytes, bool mayDefer);
	/// mesh: our announce, to the neighbours
	void announcePresence(Room& room, uint64_t nowMs);
	/// mesh: members heard of within the TTL and us, sorted; empty if nobody else
	std::vector<RsGxsId> presentMembers(const Room& room, uint64_t nowMs) const;
	/// The invitation of a public room: the same rights for anybody who has it.
	bool publicInvitation(const Room& room, std::string& invitation) const;
	void answerHello(Room& room, const RsGxsId& member, const RsDistantRoomHelloItem& hello);
	void answerMeshHello(Room& room, const RsGxsId& peer, const RsDistantRoomHelloItem& hello);
	/// mesh: the HELLO shows an item we lack
	bool helloHoldsMore(const Room& room, const RsDistantRoomHelloItem& hello) const;
	void tellRemoved(Room& room, const RsGxsId& id, const RsDistantRoomHelloItem& hello);
	/// Member side: our identity was expelled; the room keeps its history, without a link.
	static bool removed(const Room& room);
	/// The room keeps a route: not expelled, and if closed, while it hands the
	/// CLOSE to the members who come back (the host, every mesh member).
	bool linked(const Room& room, uint64_t nowMs) const;
	/**
	 * @param full mesh: every author; else those whose messages changed
	 *	lately here, and those of answering
	 */
	void sendHello( Room& room, const RsGxsId& to, uint64_t nowMs, bool full = true,
	                const RsDistantRoomHelloItem* answering = nullptr );
	void resendOutbox(Room& room, uint64_t nowMs);
	void pruneOutbox(Room& room, uint64_t confirmedCounter);
	void retryPending(Room& room);
	void onLinkUp(const RsGxsTunnelId& tunnel, uint64_t nowMs);
	void periodic(uint64_t nowMs);
	void count(Verdict v);
	/// nickname of a participant: signed in the room, else from the identity cache
	std::string nameIn(const Room& room, const RsGxsId& id) const;
	uint64_t helloPeriodMs() const;
	uint64_t presencePeriodMs() const;
	uint64_t presenceTtlMs() const;
	uint64_t leaveGiveUpMs() const;
	uint64_t closedKeepMs() const;
	/// What the API answers changed: moves the revision, and saves if priority says so.
	void stateChanged(RsConfigMgr::CheckPriority priority);
	void stateChanged() { ++mRevision; }

	RsMutex mMtx;	/// rooms, router, statistics
	std::map<RsDistantRoomId, std::unique_ptr<Room> > mRooms;
	std::unique_ptr<DistantRoomRouter> mRouter;
	RsDistantRoomStats mStats;
	uint32_t mTimeScale;
	uint64_t mLastPurgeMs;
	uint64_t mLastLinkCheckMs;
	uint64_t mLastRouterTickMs;
	uint64_t mLastLinkPollMs;	/// service thread only
	std::atomic<uint64_t> mRevision;	/// read without mMtx, see getRoomsRevision()

	/// room identities of the rooms we closed and forgot, deleted without mMtx
	std::vector<RsGxsId> mIdentitiesToDelete;

	RsMutex mQueueMtx;	/// what the tunnel callbacks hand over
	std::vector<Incoming> mIncoming;

	RsGxsTunnelService* mTunnels;
	RsGixs* mGixs;
	RsIdentity* mIdentity;
};
