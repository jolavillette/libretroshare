/*******************************************************************************
 * libretroshare/src/retroshare: rsdistantrooms.h                              *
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

#include <cstdint>
#include <string>
#include <vector>

#include "retroshare/rsids.h"
#include "retroshare/rstypes.h"
#include "serialiser/rsserializable.h"
#include "serialiser/rstypeserializer.h"
#include "util/rstime.h"

/*
 * Distant rooms: group conversations whose content only members read, carried
 * by GXS tunnels, so that friends who are not members may relay them.
 *
 * A hosted room (version 0) has a conductor: the node that creates the room
 * conducts it under a room identity made for it; every member keeps one GXS
 * tunnel to that identity and the conductor forwards each item to the other
 * members, keeping it for the members who are away.
 *
 * A mesh room has none: each member keeps a few tunnels to other members (a
 * ring in the order of the identities, plus chords) and passes every new item
 * on; neighbours compare what they hold when a tunnel comes up and every HELLO
 * period, and send each other what is missing.
 *
 * Every message and every change of the room (creation, invitation, join,
 * leave, role, expulsion, settings) is signed by its author, so that a member
 * can check what the conductor forwards: the conductor can drop or delay an
 * item, it cannot forge or alter one. The room rules are data in the signed
 * change log, checked by every member.
 */

class RsDistantRooms;

/**
 * Pointer to global instance of RsDistantRooms service implementation
 * @jsonapi{development}
 */
extern RsDistantRooms* rsDistantRooms;

using RsDistantRoomId = t_RsGenericIdType<16, false, RsGenericIdType::DISTANT_ROOM>;

enum class RsDistantRoomRole : uint8_t
{
	NONE   = 0,	/// not a member (left, expelled, or never joined)
	READER = 1,	/// reads only
	WRITER = 2,	/// reads and posts
	ADMIN  = 3,	/// posts, invites, expels readers and writers, changes settings
	OWNER  = 4	/// everything; one per room, none in a public room
};

enum class RsDistantRoomListVisibility : uint8_t
{
	ALL    = 0,	/// every member sees the member list
	ADMINS = 1,	/// only owner and admins see it; members see the count
	NOBODY = 2	/// only the owner sees it; members see the count
};

/// How the items of a room travel; fixed when the room is created.
enum class RsDistantRoomRouting : uint8_t
{
	HOSTED = 0,	/// one conductor, one tunnel per member to it
	MESH   = 1	/// no conductor, a few tunnels per member to other members
};

/** Room rules: data of the signed change log, checked by every member. */
struct RsDistantRoomPolicy : RsSerializable
{
	/// lowest role that may post; ADMIN makes a one-way room
	RsDistantRoomRole mPostRole = RsDistantRoomRole::WRITER;
	/// role given to an invited member when it joins
	RsDistantRoomRole mJoinRole = RsDistantRoomRole::WRITER;
	RsDistantRoomListVisibility mListVisibility = RsDistantRoomListVisibility::ALL;
	/// how long the conductor keeps an item for an absent member, in seconds
	uint32_t mRetentionSecs = 86400;
	/// how long members keep the history on disk, in seconds; 0 = not kept
	uint32_t mHistorySecs = 30*86400;
	/// fixed at creation: a change of settings keeps the routing of the room
	RsDistantRoomRouting mRouting = RsDistantRoomRouting::HOSTED;
	/// mesh: rings in a shuffled order on top of the sorted one, each one up
	/// to two more tunnels per member; 0 = the sorted ring only. Fixed at creation.
	uint8_t mMeshChords = 1;
	/// Public room, mesh only, fixed at creation: whoever has its link joins it,
	/// and every member may hand the link out. Every member, its creator
	/// included, is a writer. Nobody owns the room: there are no admins, no
	/// expulsion, no change of settings, and nobody closes it.
	bool mPublic = false;

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override
	{
		RS_SERIAL_PROCESS(mPostRole);
		RS_SERIAL_PROCESS(mJoinRole);
		RS_SERIAL_PROCESS(mListVisibility);
		RS_SERIAL_PROCESS(mRetentionSecs);
		RS_SERIAL_PROCESS(mHistorySecs);
		RS_SERIAL_PROCESS(mRouting);
		RS_SERIAL_PROCESS(mMeshChords);
		RS_SERIAL_PROCESS(mPublic);
	}
};

struct RsDistantRoomMember : RsSerializable
{
	RsGxsId mId;
	RsDistantRoomRole mRole = RsDistantRoomRole::NONE;
	/// conductor, or mesh room: a tunnel to this member is up; hosted room, member side: unknown
	bool mReachable = false;
	/// nickname the member signed in its last change event, else the one of
	/// the identity if this node knows it; empty if neither
	std::string mName;
	/// mesh room: the member announced itself lately (we always are); hosted
	/// room: as mReachable
	bool mOnline = false;

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override
	{
		RS_SERIAL_PROCESS(mId);
		RS_SERIAL_PROCESS(mRole);
		RS_SERIAL_PROCESS(mReachable);
		RS_SERIAL_PROCESS(mName);
		RS_SERIAL_PROCESS(mOnline);
	}
};

struct RsDistantRoomInfo : RsSerializable
{
	RsDistantRoomId mRoomId;
	std::string mName;
	RsGxsId mConductorId;	/// room identity of the conductor
	RsGxsId mOwnId;			/// identity this node uses in the room
	bool mIsConductor = false;
	RsDistantRoomRole mOwnRole = RsDistantRoomRole::NONE;
	RsDistantRoomPolicy mPolicy;
	/// members this node may see under the policy (all of them on the conductor)
	std::vector<RsDistantRoomMember> mMembers;
	uint32_t mMemberCount = 0;
	/// hosted room, member side: the tunnel to the conductor is up; mesh room:
	/// at least one tunnel to another member is up
	bool mConductorReachable = false;
	/// member side: our identity was expelled; the room keeps its history until we leave it
	bool mRemoved = false;
	/// the owner closed the room: it keeps its history, read only, until we leave it
	bool mClosed = false;
	uint32_t mEventCount = 0;	/// length of the change log held here
	uint32_t mMessageCount = 0;	/// messages held here
	uint32_t mLinks = 0;		/// tunnels of this room that carry data now
	/// mesh: members heard of lately (presence announces), us included; 0 if
	/// we have heard of nobody, and then every member counts as online
	uint32_t mPresent = 0;

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override
	{
		RS_SERIAL_PROCESS(mRoomId);
		RS_SERIAL_PROCESS(mName);
		RS_SERIAL_PROCESS(mConductorId);
		RS_SERIAL_PROCESS(mOwnId);
		RS_SERIAL_PROCESS(mIsConductor);
		RS_SERIAL_PROCESS(mOwnRole);
		RS_SERIAL_PROCESS(mPolicy);
		RS_SERIAL_PROCESS(mMembers);
		RS_SERIAL_PROCESS(mMemberCount);
		RS_SERIAL_PROCESS(mConductorReachable);
		RS_SERIAL_PROCESS(mRemoved);
		RS_SERIAL_PROCESS(mEventCount);
		RS_SERIAL_PROCESS(mMessageCount);
		RS_SERIAL_PROCESS(mLinks);
		RS_SERIAL_PROCESS(mPresent);
		RS_SERIAL_PROCESS(mClosed);
	}
};

struct RsDistantRoomMessage : RsSerializable
{
	RsGxsId mAuthor;
	uint64_t mCounter = 0;	/// with mAuthor, the message id
	rstime_t mSendTime = 0;	/// author's clock
	rstime_t mRecvTime = 0;	/// this node's clock, milliseconds since the epoch
	std::string mText;
	/// author's nickname, as RsDistantRoomMember::mName; empty if unknown
	std::string mAuthorName;

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override
	{
		RS_SERIAL_PROCESS(mAuthor);
		RS_SERIAL_PROCESS(mCounter);
		RS_SERIAL_PROCESS(mSendTime);
		RS_SERIAL_PROCESS(mRecvTime);
		RS_SERIAL_PROCESS(mText);
		RS_SERIAL_PROCESS(mAuthorName);
	}
};

/** Counters a test bench reads to check the validation rules. */
struct RsDistantRoomStats : RsSerializable
{
	uint32_t mItemsReceived = 0;
	uint32_t mRejectedBadSignature = 0;	/// signature missing or wrong
	uint32_t mRejectedNotAllowed = 0;	/// author lacks the right under the policy
	/// conductor: message counter already seen from that author (a replay)
	uint32_t mRejectedDuplicate = 0;
	uint32_t mRejectedBadChain = 0;		/// change event not following the log
	uint32_t mRejectedMalformed = 0;	/// unknown version, room or format
	uint32_t mForwarded = 0;			/// conductor: copies sent to members
	uint32_t mQueued = 0;				/// conductor: copies waiting for an absent member
	uint32_t mLinksUp = 0;				/// tunnels of the rooms that carry data now
	/// tunnels the rooms need that carry no data now: dug for, or waited for
	uint32_t mLinksWanted = 0;
	uint32_t mLinksRequested = 0;		/// tunnel requests made since the start
	uint32_t mHelloSent = 0;			/// HELLO items sent
	uint64_t mHelloBytes = 0;			/// their size, in bytes
	uint32_t mPresenceSent = 0;			/// mesh: presence announces sent, ours and passed on
	/// mesh: copies of items already held, dropped before checking their signature
	uint32_t mDuplicatesDropped = 0;
	/// rooms we left whose departure no other node is known to hold yet
	/// (not the rooms we closed)
	uint32_t mRoomsLeaving = 0;

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override
	{
		RS_SERIAL_PROCESS(mItemsReceived);
		RS_SERIAL_PROCESS(mRejectedBadSignature);
		RS_SERIAL_PROCESS(mRejectedNotAllowed);
		RS_SERIAL_PROCESS(mRejectedDuplicate);
		RS_SERIAL_PROCESS(mRejectedBadChain);
		RS_SERIAL_PROCESS(mRejectedMalformed);
		RS_SERIAL_PROCESS(mForwarded);
		RS_SERIAL_PROCESS(mQueued);
		RS_SERIAL_PROCESS(mLinksUp);
		RS_SERIAL_PROCESS(mLinksWanted);
		RS_SERIAL_PROCESS(mLinksRequested);
		RS_SERIAL_PROCESS(mHelloSent);
		RS_SERIAL_PROCESS(mHelloBytes);
		RS_SERIAL_PROCESS(mPresenceSent);
		RS_SERIAL_PROCESS(mDuplicatesDropped);
		RS_SERIAL_PROCESS(mRoomsLeaving);
	}
};

class RsDistantRooms
{
public:
	/**
	 * @brief Create a room
	 * @jsonapi{development}
	 * @param[in] name room name, seen by members and invitees
	 * @param[in] ownerId own identity that owns the room
	 * @param[in] policy room rules; mRouting must be MESH, mPublic makes a
	 *	public room
	 * @param[out] roomId id of the new room
	 * @return false if the owner identity is not ours, or for a hosted room:
	 *	their creation is disabled
	 */
	virtual bool createRoom( const std::string& name, const RsGxsId& ownerId,
	                         const RsDistantRoomPolicy& policy,
	                         RsDistantRoomId& roomId ) = 0;

	/**
	 * @brief Invite an identity; the invitation is handed over out of band
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @param[in] inviteeId identity invited; not used in a public room
	 * @param[out] invitation text the invitee passes to joinRoom(); in a public
	 *	room, text anybody passes to joinPublicRoom()
	 * @return false if this node may not invite under the room policy, or if the
	 *	identity is a member already
	 */
	virtual bool inviteToRoom( const RsDistantRoomId& roomId,
	                           const RsGxsId& inviteeId,
	                           std::string& invitation ) = 0;

	/**
	 * @brief Join a room with an invitation made for one of our identities
	 * @jsonapi{development}
	 * @param[in] invitation text made by inviteToRoom()
	 * @param[out] roomId room joined
	 * @return false if the invitation is malformed, badly signed or not for
	 *	one of our identities
	 */
	virtual bool joinRoom( const std::string& invitation,
	                       RsDistantRoomId& roomId ) = 0;

	/**
	 * @brief Join a public room with the invitation of any of its members
	 * @jsonapi{development}
	 * @param[in] invitation text made by inviteToRoom()
	 * @param[in] ownId own identity to take part with
	 * @param[out] roomId room joined
	 * @return false if the invitation is malformed or not one of a public
	 *	room, if the identity is not ours, or if we are in the room already
	 */
	virtual bool joinPublicRoom( const std::string& invitation, const RsGxsId& ownId,
	                             RsDistantRoomId& roomId ) = 0;

	/**
	 * @brief Post a text message
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @param[in] text message
	 * @param[out] counter message counter; (own room identity, counter) is the
	 *	message id
	 * @return false if we may not post under the room policy
	 */
	virtual bool sendRoomMessage( const RsDistantRoomId& roomId,
	                              const std::string& text,
	                              uint64_t& counter ) = 0;

	/**
	 * @brief Messages held for a room, oldest first
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @param[in] sinceRecvTimeMs only messages received after this time
	 *	(milliseconds since the epoch, this node's clock); 0 for all
	 * @param[out] messages messages
	 * @return false if the room is unknown
	 */
	virtual bool getRoomMessages( const RsDistantRoomId& roomId,
	                              rstime_t sinceRecvTimeMs,
	                              std::vector<RsDistantRoomMessage>& messages ) = 0;

	/**
	 * @brief Rooms this node conducts or is a member of
	 * @jsonapi{development}
	 * @param[out] roomIds rooms
	 * @return false on error
	 */
	virtual bool getRooms(std::vector<RsDistantRoomId>& roomIds) = 0;

	/**
	 * @brief Room details as this node may see them
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @param[out] info details
	 * @return false if the room is unknown
	 */
	virtual bool getRoomInfo( const RsDistantRoomId& roomId,
	                          RsDistantRoomInfo& info ) = 0;

	/**
	 * @brief Revision of what getRooms(), getRoomInfo() and getRoomMessages()
	 *	answer: it moves whenever they may answer something new. It reads a
	 *	counter and never waits, so a client may call it often and read the
	 *	rooms only when it moved. Nicknames found later in the identity cache
	 *	do not move it.
	 * @jsonapi{development}
	 * @param[out] revision current revision
	 * @return true
	 */
	virtual bool getRoomsRevision(uint64_t& revision) = 0;

	/**
	 * @brief Change the room rules (owner and admins)
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @param[in] policy new rules
	 * @return false if we may not change them
	 */
	virtual bool setRoomPolicy( const RsDistantRoomId& roomId,
	                            const RsDistantRoomPolicy& policy ) = 0;

	/**
	 * @brief Change a member's role (owner; admins for readers and writers)
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @param[in] memberId member
	 * @param[in] role new role, never OWNER
	 * @return false if we may not do it
	 */
	virtual bool setMemberRole( const RsDistantRoomId& roomId,
	                            const RsGxsId& memberId,
	                            RsDistantRoomRole role ) = 0;

	/**
	 * @brief Expel a member: it receives nothing posted after the expulsion
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @param[in] memberId member expelled
	 * @return false if we may not do it
	 */
	virtual bool expelMember( const RsDistantRoomId& roomId,
	                          const RsGxsId& memberId ) = 0;

	/**
	 * @brief Leave a room and forget it
	 * The room is gone from this API at once. A member's departure is sent
	 * again, on every link that comes up, until it comes back from the host
	 * or a member (then the room is forgotten here), for a week at most.
	 * The owner closes the room: every member keeps it read only, and the
	 * host (mesh: every member) hands the closing to the members who come
	 * back, for a week. A member of a closed room just forgets it.
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @return false if the room is unknown
	 */
	virtual bool leaveRoom(const RsDistantRoomId& roomId) = 0;

	/**
	 * @brief Erase the history held for a room on this node
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @return false if the room is unknown
	 */
	virtual bool eraseRoomHistory(const RsDistantRoomId& roomId) = 0;

	/**
	 * @brief Validation and forwarding counters, for tests
	 * @jsonapi{development}
	 * @param[out] stats counters since the start of the node
	 * @return true
	 */
	virtual bool getRoomStats(RsDistantRoomStats& stats) = 0;

	/**
	 * @brief Hand an item to the room logic as if a tunnel had carried it, for
	 *	tests of the validation rules (forged or altered items)
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @param[in] fromId identity the item claims to come from through the
	 *	tunnel
	 * @param[in] itemBase64 serialised item, base64
	 * @return false if the room is unknown or the item cannot be decoded
	 */
	virtual bool injectRoomItem( const RsDistantRoomId& roomId,
	                             const RsGxsId& fromId,
	                             const std::string& itemBase64 ) = 0;

	/**
	 * @brief Serialised form of a held item, for tests: the last message of a
	 *	room, so that a bench can alter it and inject it back
	 * @jsonapi{development}
	 * @param[in] roomId room
	 * @param[out] itemBase64 serialised item, base64
	 * @return false if the room is unknown or holds no message
	 */
	virtual bool getLastRoomItem( const RsDistantRoomId& roomId,
	                              std::string& itemBase64 ) = 0;

	/**
	 * @brief Scale the time constants (retention, keep-alive, retries), for
	 *	tests that compress a day into minutes
	 * @jsonapi{development}
	 * @param[in] factor durations are divided by this value; 1 = normal
	 * @return false if factor is 0
	 */
	virtual bool setRoomTimeScale(uint32_t factor) = 0;

	virtual ~RsDistantRooms();
};
