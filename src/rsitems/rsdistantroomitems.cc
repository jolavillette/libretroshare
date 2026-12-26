/*******************************************************************************
 * libretroshare/src/rsitems: rsdistantroomitems.cc                            *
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

#include "rsitems/rsdistantroomitems.h"

#include "util/rsdir.h"

namespace
{
/// An RSA key TLV cannot be written empty (SetTlv checks the key first), and
/// most kinds of event carry no key: a presence byte comes first, then the key
/// only if it is set.
void processOptionalKey(
        RsGenericSerializer::SerializeJob j, RsGenericSerializer::SerializeContext& ctx,
        RsTlvPublicRSAKey& key, const std::string& name )
{
	uint8_t present = key.keyId.isNull() ? 0 : 1;
	RsTypeSerializer::serial_process(j, ctx, present, name + "Present");
	if(present) RsTypeSerializer::serial_process(j, ctx, key, name);
}

/// Fields appended to an item: written when they are set, read when the item
/// has them, so that an item without them keeps its bytes and its signature.
bool appended( RsGenericSerializer::SerializeJob j,
               const RsGenericSerializer::SerializeContext& ctx, bool set )
{
	if(j == RsGenericSerializer::DESERIALIZE) return ctx.mOffset < ctx.mSize;
	return set;
}
}

RsItem* RsDistantRoomSerialiser::create_item(uint16_t service, uint8_t subtype) const
{
	if(service != static_cast<uint16_t>(RsServiceType::DISTANT_ROOM)) return nullptr;

	switch(subtype)
	{
	case RS_PKT_SUBTYPE_DISTANT_ROOM_MSG:        return new RsDistantRoomMsgItem();
	case RS_PKT_SUBTYPE_DISTANT_ROOM_EVENT:      return new RsDistantRoomEventItem();
	case RS_PKT_SUBTYPE_DISTANT_ROOM_HELLO:      return new RsDistantRoomHelloItem();
	case RS_PKT_SUBTYPE_DISTANT_ROOM_INVITATION: return new RsDistantRoomInvitationItem();
	case RS_PKT_SUBTYPE_DISTANT_ROOM_CONFIG:     return new RsDistantRoomConfigItem();
	case RS_PKT_SUBTYPE_DISTANT_ROOM_PRESENCE:   return new RsDistantRoomPresenceItem();
	default: return nullptr;
	}
}

/* The version byte comes first in every item, then the room id. A node that
 * reads an item of a higher version still reads the fields it knows, since
 * fields are only appended; the room logic decides what to do with it. */

void RsDistantRoomMsgItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RS_SERIAL_PROCESS(mVersion);
	RS_SERIAL_PROCESS(mRoomId);
	RS_SERIAL_PROCESS(mAuthor);
	RS_SERIAL_PROCESS(mCounter);
	RS_SERIAL_PROCESS(mSendTime);
	RS_SERIAL_PROCESS(mText);
	if(!(ctx.mFlags & RsSerializationFlags::SIGNATURE))
		RS_SERIAL_PROCESS(mSignature);
}

void RsDistantRoomEventItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RS_SERIAL_PROCESS(mVersion);
	RS_SERIAL_PROCESS(mRoomId);
	RS_SERIAL_PROCESS(mAuthor);
	RS_SERIAL_PROCESS(mCounter);
	RS_SERIAL_PROCESS(mSendTime);
	RS_SERIAL_PROCESS(mPrev);
	RS_SERIAL_PROCESS(mEpoch);
	RS_SERIAL_PROCESS(mKind);
	RS_SERIAL_PROCESS(mName);
	RS_SERIAL_PROCESS(mTarget);
	RS_SERIAL_PROCESS(mRole);
	// The policy field by field: its routing fields are appended at the end.
	RS_SERIAL_PROCESS(mPolicy.mPostRole);
	RS_SERIAL_PROCESS(mPolicy.mJoinRole);
	RS_SERIAL_PROCESS(mPolicy.mListVisibility);
	RS_SERIAL_PROCESS(mPolicy.mRetentionSecs);
	RS_SERIAL_PROCESS(mPolicy.mHistorySecs);
	processOptionalKey(j, ctx, mKey, "mKey");
	processOptionalKey(j, ctx, mTargetKey, "mTargetKey");
	RS_SERIAL_PROCESS(mRef);
	if(!(ctx.mFlags & RsSerializationFlags::SIGNATURE))
		RS_SERIAL_PROCESS(mSignature);
	// Signed too: the signature leaves out mSignature only.
	if(appended(j, ctx, mPolicy.mRouting != RsDistantRoomRouting::HOSTED))
	{
		RS_SERIAL_PROCESS(mPolicy.mRouting);
		RS_SERIAL_PROCESS(mPolicy.mMeshChords);
		if(appended(j, ctx, mPolicy.mInviteRole != RsDistantRoomRole::ADMIN))
			RS_SERIAL_PROCESS(mPolicy.mInviteRole);
	}
}

void RsDistantRoomHelloItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RS_SERIAL_PROCESS(mVersion);
	RS_SERIAL_PROCESS(mRoomId);
	RS_SERIAL_PROCESS(mEventCount);
	RS_SERIAL_PROCESS(mLastEvent);
	RS_SERIAL_PROCESS(mHighWater);
	if(appended(j, ctx, !mHeads.empty() || !mRecent.empty() || mPartial))
	{
		RS_SERIAL_PROCESS(mHeads);
		RS_SERIAL_PROCESS(mRecent);
		if(appended(j, ctx, mPartial)) RS_SERIAL_PROCESS(mPartial);
	}
}

void RsDistantRoomPresenceItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RS_SERIAL_PROCESS(mVersion);
	RS_SERIAL_PROCESS(mRoomId);
	RS_SERIAL_PROCESS(mAuthor);
	RS_SERIAL_PROCESS(mSeq);
	if(!(ctx.mFlags & RsSerializationFlags::SIGNATURE))
		RS_SERIAL_PROCESS(mSignature);
}

void RsDistantRoomInvitationItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RS_SERIAL_PROCESS(mVersion);
	RS_SERIAL_PROCESS(mRoomId);
	RS_SERIAL_PROCESS(mName);
	RS_SERIAL_PROCESS(mConductorId);
	processOptionalKey(j, ctx, mConductorKey, "mConductorKey");
	RS_SERIAL_PROCESS(mInvitee);
	RS_SERIAL_PROCESS(mInviteEvent);
	if(appended(j, ctx, mRouting != RsDistantRoomRouting::HOSTED))
	{
		RS_SERIAL_PROCESS(mRouting);
		RS_SERIAL_PROCESS(mContacts);
	}
}

void RsDistantRoomConfigItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RS_SERIAL_PROCESS(mVersion);
	RS_SERIAL_PROCESS(mRoomId);
	RS_SERIAL_PROCESS(mName);
	RS_SERIAL_PROCESS(mIsConductor);
	RS_SERIAL_PROCESS(mOwnId);
	RS_SERIAL_PROCESS(mConductorId);
	processOptionalKey(j, ctx, mConductorKey, "mConductorKey");
	RS_SERIAL_PROCESS(mOwnCounter);
	RS_SERIAL_PROCESS(mEvents);
	RS_SERIAL_PROCESS(mMessages);
	RS_SERIAL_PROCESS(mOutbox);
	RS_SERIAL_PROCESS(mFloors);
	if(appended(j, ctx, mRouting != RsDistantRoomRouting::HOSTED || mLeftAtMs))
	{
		RS_SERIAL_PROCESS(mRouting);
		RS_SERIAL_PROCESS(mContacts);
	}
	if(appended(j, ctx, mLeftAtMs != 0)) RS_SERIAL_PROCESS(mLeftAtMs);
}

namespace RsDistantRoomCodec
{
std::vector<uint8_t> toBytes(RsItem* item, RsSerializationFlags flags)
{
	RsDistantRoomSerialiser ser(flags);
	uint32_t size = ser.size(item);
	std::vector<uint8_t> out(size);
	if(!size || !ser.serialise(item, out.data(), &size)) return {};
	out.resize(size);
	return out;
}

RsItem* fromBytes(const uint8_t* data, uint32_t size)
{
	if(!data || !size) return nullptr;
	// deserialise() takes a non-const buffer and may adjust size
	std::vector<uint8_t> copy(data, data + size);
	uint32_t s = size;
	return RsDistantRoomSerialiser().deserialise(copy.data(), &s);
}

Sha1CheckSum hashOf(RsItem* item)
{
	std::vector<uint8_t> b = toBytes(item);
	if(b.empty()) return Sha1CheckSum();
	return RsDirUtil::sha1sum(b.data(), b.size());
}
}
