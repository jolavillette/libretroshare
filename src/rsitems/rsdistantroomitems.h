/*******************************************************************************
 * libretroshare/src/rsitems: rsdistantroomitems.h                             *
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

#include <map>
#include <string>
#include <vector>

#include "retroshare/rsdistantrooms.h"
#include "rsitems/itempriorities.h"
#include "rsitems/rsitem.h"
#include "rsitems/rsserviceids.h"
#include "serialiser/rsserializer.h"
#include "serialiser/rstlvkeys.h"

/*
 * Items of the distant rooms. They travel inside GXS tunnels (service id
 * DISTANT_ROOM_GXS_TUNNEL_SERVICE_ID) and in the room configuration file.
 *
 * Every item starts with a version byte (RS_DISTANT_ROOM_ITEM_VERSION). Fields
 * are only ever appended: a node reads what it knows of a newer item.
 *
 * RsDistantRoomMsgItem, RsDistantRoomEventItem and RsDistantRoomPresenceItem
 * are signed by their author:
 * the signature covers the item serialised without it
 * (RsSerializationFlags::SIGNATURE). They are kept and forwarded as they are.
 */

static const uint8_t RS_DISTANT_ROOM_ITEM_VERSION = 1;

static const uint8_t RS_PKT_SUBTYPE_DISTANT_ROOM_MSG        = 0x01;
static const uint8_t RS_PKT_SUBTYPE_DISTANT_ROOM_EVENT      = 0x02;
static const uint8_t RS_PKT_SUBTYPE_DISTANT_ROOM_HELLO      = 0x03;
static const uint8_t RS_PKT_SUBTYPE_DISTANT_ROOM_INVITATION = 0x04;
static const uint8_t RS_PKT_SUBTYPE_DISTANT_ROOM_CONFIG     = 0x05;
static const uint8_t RS_PKT_SUBTYPE_DISTANT_ROOM_PRESENCE   = 0x06;

/// Kinds of change events, the room state is the result of the log.
enum class RsDistantRoomEventKind : uint8_t
{
	CREATE   = 1,	/// by the owner: name, policy, owner key, conductor id and key
	INVITE   = 2,	/// target invited
	JOIN     = 3,	/// by the invitee: its key, names the INVITE in mRef
	LEAVE    = 4,	/// by the member leaving
	ROLE     = 5,	/// target gets mRole
	EXPEL    = 6,	/// target expelled
	SETTINGS = 7,	/// new policy
	CLOSE    = 8	/// by the owner, who leaves: the room ends, nothing is accepted after it
};

/** Bytes of a serialised item, kept as they were received or made. */
struct RsDistantRoomBlob : RsSerializable
{
	std::vector<uint8_t> mBytes;
	uint64_t mTime = 0;	/// milliseconds since the epoch: when received or queued

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override
	{
		RS_SERIAL_PROCESS(mBytes);
		RS_SERIAL_PROCESS(mTime);
	}
};

class RsDistantRoomItem : public RsItem
{
public:
	explicit RsDistantRoomItem(uint8_t subtype) :
	    RsItem( RS_PKT_VERSION_SERVICE, RsServiceType::DISTANT_ROOM, subtype,
	            QOS_PRIORITY_RS_CHAT_ITEM ) {}
	void clear() override {}

	uint8_t mVersion = RS_DISTANT_ROOM_ITEM_VERSION;
	RsDistantRoomId mRoomId;
};

/** A message, signed by its author. Id = (mAuthor, mCounter). */
class RsDistantRoomMsgItem : public RsDistantRoomItem
{
public:
	RsDistantRoomMsgItem() : RsDistantRoomItem(RS_PKT_SUBTYPE_DISTANT_ROOM_MSG) {}

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	RsGxsId mAuthor;
	uint64_t mCounter = 0;
	uint64_t mSendTime = 0;	/// seconds since the epoch, author's clock
	std::string mText;
	RsTlvKeySignature mSignature;
};

/** A change of the room, signed by its author. */
class RsDistantRoomEventItem : public RsDistantRoomItem
{
public:
	RsDistantRoomEventItem() : RsDistantRoomItem(RS_PKT_SUBTYPE_DISTANT_ROOM_EVENT) {}

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	RsGxsId mAuthor;
	uint64_t mCounter = 0;	/// author's counter, shared with its messages
	uint64_t mSendTime = 0;
	/// hashes of the events this one follows (none for CREATE): hosted room,
	/// the last event its author held; mesh room, every head of its log
	std::vector<Sha1CheckSum> mPrev;
	/// group key epoch; always 0 in v0, kept for a decentralised version
	uint32_t mEpoch = 0;
	RsDistantRoomEventKind mKind = RsDistantRoomEventKind::CREATE;

	/* Payload: each kind uses some of these fields. */
	std::string mName;				/// CREATE
	RsGxsId mTarget;				/// INVITE, ROLE, EXPEL; CREATE: conductor id
	RsDistantRoomRole mRole = RsDistantRoomRole::NONE;	/// ROLE
	RsDistantRoomPolicy mPolicy;	/// CREATE, SETTINGS; routing fields appended, mesh rooms only
	RsTlvPublicRSAKey mKey;			/// CREATE: owner key; JOIN: joiner key
	RsTlvPublicRSAKey mTargetKey;	/// CREATE: conductor key
	Sha1CheckSum mRef;				/// JOIN: hash of its INVITE

	RsTlvKeySignature mSignature;
};

/**
 * Not signed, not kept. Member to conductor: what the member holds, so that the
 * conductor sends what is missing. Conductor to member: answers with the same
 * item when it has nothing to send, so that the member knows it is up to date.
 * Mesh room: between neighbours, both ways; each sends the other what it lacks.
 */
class RsDistantRoomHelloItem : public RsDistantRoomItem
{
public:
	RsDistantRoomHelloItem() : RsDistantRoomItem(RS_PKT_SUBTYPE_DISTANT_ROOM_HELLO) {}

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	/// number of events of the log held
	uint32_t mEventCount = 0;
	/// hash of the last event held
	Sha1CheckSum mLastEvent;
	/// highest message counter held per author
	std::map<RsGxsId, uint64_t> mHighWater;

	/* Appended, mesh rooms. */
	/// events of the log no other event follows
	std::vector<Sha1CheckSum> mHeads;
	/// per author: bit k set if the message of counter mHighWater - k is held
	/// (k < 64), so that a neighbour sends what missed a flood
	std::map<RsGxsId, uint64_t> mRecent;
	/// mHighWater and mRecent name only the authors whose messages changed
	/// lately here: an author left out says nothing of what we hold of it
	bool mPartial = false;
};

/**
 * Mesh room: a member says it is online. Every member passes on the latest
 * one of each author, and links to the members heard of lately only.
 */
class RsDistantRoomPresenceItem : public RsDistantRoomItem
{
public:
	RsDistantRoomPresenceItem() : RsDistantRoomItem(RS_PKT_SUBTYPE_DISTANT_ROOM_PRESENCE) {}

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	RsGxsId mAuthor;
	uint64_t mSeq = 0;	/// milliseconds since the epoch, author's clock: the latest one counts
	RsTlvKeySignature mSignature;
};

/** Handed over out of band (base64); everything the invitee needs to join. */
class RsDistantRoomInvitationItem : public RsDistantRoomItem
{
public:
	RsDistantRoomInvitationItem() : RsDistantRoomItem(RS_PKT_SUBTYPE_DISTANT_ROOM_INVITATION) {}

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	std::string mName;
	RsGxsId mConductorId;
	RsTlvPublicRSAKey mConductorKey;
	RsGxsId mInvitee;			/// null: public room, for anybody
	Sha1CheckSum mInviteEvent;	/// hash of the INVITE event in the log; public room: of the CREATE event

	/* Appended, mesh rooms. */
	RsDistantRoomRouting mRouting = RsDistantRoomRouting::HOSTED;
	/// members the invitee links to first, to send its JOIN and get the log
	std::vector<RsGxsId> mContacts;
};

/** One room in distantrooms.cfg: role of this node, keys, log and messages. */
class RsDistantRoomConfigItem : public RsDistantRoomItem
{
public:
	RsDistantRoomConfigItem() : RsDistantRoomItem(RS_PKT_SUBTYPE_DISTANT_ROOM_CONFIG) {}

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	std::string mName;
	bool mIsConductor = false;
	RsGxsId mOwnId;
	RsGxsId mConductorId;
	RsTlvPublicRSAKey mConductorKey;
	uint64_t mOwnCounter = 0;
	/// serialised events and messages, in the order they were accepted
	std::vector<RsDistantRoomBlob> mEvents;
	std::vector<RsDistantRoomBlob> mMessages;
	/// member: own items the conductor has not confirmed yet
	std::vector<RsDistantRoomBlob> mOutbox;
	/// per author: counters at or below this one are known (dropped by retention)
	std::map<RsGxsId, uint64_t> mFloors;

	/* Appended, mesh rooms. */
	RsDistantRoomRouting mRouting = RsDistantRoomRouting::HOSTED;
	/// contacts of the invitation, until our JOIN takes effect
	std::vector<RsGxsId> mContacts;

	/* Appended, rooms we left. */
	/// when we left, ms; 0: we are in the room
	uint64_t mLeftAtMs = 0;
};

struct RsDistantRoomSerialiser : RsServiceSerializer
{
	explicit RsDistantRoomSerialiser(RsSerializationFlags flags = RsSerializationFlags::NONE) :
	    RsServiceSerializer(static_cast<uint16_t>(RsServiceType::DISTANT_ROOM), flags) {}

	RsItem* create_item(uint16_t service, uint8_t subtype) const override;
};

namespace RsDistantRoomCodec
{
/// Serialise an item; empty on error.
std::vector<uint8_t> toBytes(RsItem* item, RsSerializationFlags flags = RsSerializationFlags::NONE);
/// Deserialise; nullptr on error. The caller owns the item.
RsItem* fromBytes(const uint8_t* data, uint32_t size);
/// SHA1 of the full serialised item (signature included).
Sha1CheckSum hashOf(RsItem* item);
}
