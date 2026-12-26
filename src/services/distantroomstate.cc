/*******************************************************************************
 * libretroshare/src/services: distantroomstate.cc                             *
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

#include "services/distantroomstate.h"

#include "gxs/gxssecurity.h"
#include "util/rsdir.h"

using Kind = RsDistantRoomEventKind;
using Role = RsDistantRoomRole;

namespace
{
/// A member's nickname, cut to 64 bytes on a UTF-8 character boundary.
std::string boundedName(const std::string& name)
{
	const size_t MAX_BYTES = 64;
	if(name.size() <= MAX_BYTES) return name;
	size_t n = MAX_BYTES;
	while(n > 0 && (static_cast<unsigned char>(name[n]) & 0xC0) == 0x80) --n;
	return name.substr(0, n);
}
}

bool DistantRoomState::verifyKey(const RsTlvPublicRSAKey& key, const RsGxsId& id)
{
	return !id.isNull() && key.keyId == id && GxsSecurity::checkPublicKey(key);
}

bool DistantRoomState::verifySignature(
        RsItem* item, const RsTlvKeySignature& sig, const RsTlvPublicRSAKey& key )
{
	if(sig.keyId != key.keyId || sig.signData.bin_len == 0) return false;
	std::vector<uint8_t> b = RsDistantRoomCodec::toBytes(item, RsSerializationFlags::SIGNATURE);
	if(b.empty()) return false;
	return GxsSecurity::validateSignature(
	            reinterpret_cast<const char*>(b.data()), b.size(), key, sig );
}

RsDistantRoomRole DistantRoomState::roleOf(const RsGxsId& id) const
{
	auto it = mMembers.find(id);
	return it == mMembers.end() ? Role::NONE : it->second.role;
}

std::string DistantRoomState::nameOf(const RsGxsId& id) const
{
	auto it = mMembers.find(id);
	return it == mMembers.end() ? std::string() : it->second.name;
}

bool DistantRoomState::canSeeMembers(RsDistantRoomRole role) const
{
	switch(mPolicy.mListVisibility)
	{
	case RsDistantRoomListVisibility::ALL:    return role != Role::NONE;
	case RsDistantRoomListVisibility::ADMINS: return role >= Role::ADMIN;
	case RsDistantRoomListVisibility::NOBODY: return role == Role::OWNER;
	}
	return false;
}

bool DistantRoomState::mayPost(const RsGxsId& id) const
{
	Role r = roleOf(id);
	return !mClosed && r != Role::NONE && r >= mPolicy.mPostRole;
}

bool DistantRoomState::mayInvite(RsDistantRoomRole role) const
{
	return !mClosed && role != Role::NONE && (role >= Role::ADMIN || role >= mPolicy.mInviteRole);
}

bool DistantRoomState::inviteCounts(RsDistantRoomRole role, const RsGxsId& target) const
{
	return mayInvite(role) && !target.isNull() && !isMember(target)
	        && (role >= Role::ADMIN || !mExpelled.count(target));
}

int DistantRoomState::eventIndex(const Sha1CheckSum& h) const
{
	auto it = mEventIndex.find(h);
	return it == mEventIndex.end() ? -1 : it->second;
}

std::vector<RsGxsId> DistantRoomState::invitees() const
{
	std::vector<RsGxsId> out;
	for(const auto& i : mInvites) out.push_back(i.first);
	return out;
}

int DistantRoomState::removedAt(const RsGxsId& id) const
{
	auto it = mRemovedAt.find(id);
	return it == mRemovedAt.end() ? -1 : it->second;
}

DistantRoomState::Verdict DistantRoomState::checkRights(const RsDistantRoomEventItem& ev) const
{
	const Role author = roleOf(ev.mAuthor);
	const Role target = roleOf(ev.mTarget);
	if(mClosed) return Verdict::NOT_ALLOWED;

	switch(ev.mKind)
	{
	case Kind::CREATE:
		return Verdict::BAD_CHAIN;	// only as the first event

	case Kind::INVITE:
		if(!mayInvite(author) || ev.mTarget.isNull()) return Verdict::NOT_ALLOWED;
		// Where members invite, the log keeps an invitation without effect.
		if(target != Role::NONE && mPolicy.mInviteRole >= Role::ADMIN) return Verdict::NOT_ALLOWED;
		return Verdict::OK;

	case Kind::JOIN:
	{
		auto it = mInvites.find(ev.mAuthor);
		if(it == mInvites.end() || !it->second.count(ev.mRef)) return Verdict::NOT_ALLOWED;
		return Verdict::OK;
	}

	case Kind::LEAVE:
		if(author == Role::NONE || author == Role::OWNER) return Verdict::NOT_ALLOWED;
		return Verdict::OK;

	case Kind::ROLE:
		if(ev.mRole == Role::NONE || ev.mRole == Role::OWNER) return Verdict::NOT_ALLOWED;
		if(target == Role::NONE || ev.mTarget == ev.mAuthor) return Verdict::NOT_ALLOWED;
		if(author == Role::OWNER) return Verdict::OK;
		if(author == Role::ADMIN && target < Role::ADMIN && ev.mRole < Role::ADMIN)
			return Verdict::OK;
		return Verdict::NOT_ALLOWED;

	case Kind::EXPEL:
		if(ev.mTarget == ev.mAuthor) return Verdict::NOT_ALLOWED;
		if(target == Role::NONE && !mInvites.count(ev.mTarget)) return Verdict::NOT_ALLOWED;
		if(author == Role::OWNER) return Verdict::OK;
		if(author == Role::ADMIN && target < Role::ADMIN) return Verdict::OK;
		return Verdict::NOT_ALLOWED;

	case Kind::SETTINGS:
		return author >= Role::ADMIN ? Verdict::OK : Verdict::NOT_ALLOWED;

	case Kind::CLOSE:
		return author == Role::OWNER ? Verdict::OK : Verdict::NOT_ALLOWED;
	}
	return Verdict::MALFORMED;
}

DistantRoomState::Verdict DistantRoomState::applyEvent(
        const RsDistantRoomEventItem& ev, const std::vector<uint8_t>& bytes,
        uint64_t nowMs )
{
	if(ev.mVersion < 1 || ev.mRoomId != mRoomId || bytes.empty())
		return Verdict::MALFORMED;

	const Sha1CheckSum hash = RsDirUtil::sha1sum(bytes.data(), bytes.size());
	if(mEventIndex.count(hash)) return Verdict::DUPLICATE;

	auto& evItem = const_cast<RsDistantRoomEventItem&>(ev);	// serialisation is not const

	if(mLog.empty())
	{
		/* CREATE: the owner signs with the key it carries; the conductor's id
		 * and key come with it. */
		if(ev.mKind != Kind::CREATE || !ev.mPrev.empty()) return Verdict::BAD_CHAIN;
		if(!verifyKey(ev.mKey, ev.mAuthor) || !verifyKey(ev.mTargetKey, ev.mTarget))
			return Verdict::BAD_SIGNATURE;
		if(!verifySignature(&evItem, ev.mSignature, ev.mKey))
			return Verdict::BAD_SIGNATURE;

		mName = ev.mName;
		mPolicy = ev.mPolicy;
		// Plain members invite in a mesh room only.
		if(!mesh()) mPolicy.mInviteRole = Role::ADMIN;
		mOwner = ev.mAuthor;
		mConductorId = ev.mTarget;
		mConductorKey = ev.mTargetKey;
		Member& m = mMembers[ev.mAuthor];
		m.role = Role::OWNER;
		m.key = ev.mKey;
		m.hasKey = true;
		m.joinedAtMs = nowMs;
	}
	else
	{
		if(ev.mKind == Kind::CREATE || ev.mPrev.empty()) return Verdict::BAD_CHAIN;
		for(const Sha1CheckSum& p : ev.mPrev)
			if(!mEventIndex.count(p)) return Verdict::BAD_CHAIN;

		/* The signer's key: a JOIN carries the joiner's own key, every other
		 * event is signed by a member we hold the key of. */
		const RsTlvPublicRSAKey* key = nullptr;
		if(ev.mKind == Kind::JOIN)
		{
			if(!verifyKey(ev.mKey, ev.mAuthor)) return Verdict::BAD_SIGNATURE;
			key = &ev.mKey;
		}
		else
		{
			auto it = mMembers.find(ev.mAuthor);
			if(it == mMembers.end() || !it->second.hasKey) return Verdict::NOT_ALLOWED;
			key = &it->second.key;
		}
		if(!verifySignature(&evItem, ev.mSignature, *key)) return Verdict::BAD_SIGNATURE;

		Verdict v = checkRights(ev);
		if(v != Verdict::OK) return v;

		switch(ev.mKind)
		{
		case Kind::INVITE:
			if(!inviteCounts(roleOf(ev.mAuthor), ev.mTarget)) break;
			if(mPolicy.mInviteRole >= Role::ADMIN) mInvites[ev.mTarget].clear();
			mInvites[ev.mTarget].insert(hash);
			break;
		case Kind::JOIN:
		{
			mInvites.erase(ev.mAuthor);
			mRemovedAt.erase(ev.mAuthor);
			mExpelled.erase(ev.mAuthor);
			Member& m = mMembers[ev.mAuthor];
			m.role = mPolicy.mJoinRole == Role::OWNER ? Role::ADMIN : mPolicy.mJoinRole;
			if(m.role == Role::NONE) m.role = Role::READER;
			m.key = ev.mKey;
			m.hasKey = true;
			m.joinedAtMs = nowMs;
			break;
		}
		case Kind::LEAVE:
			mMembers[ev.mAuthor].role = Role::NONE;
			mRemovedAt[ev.mAuthor] = static_cast<int>(mLog.size());
			break;
		case Kind::ROLE:
			mMembers[ev.mTarget].role = ev.mRole;
			break;
		case Kind::EXPEL:
			mInvites.erase(ev.mTarget);
			mExpelled.insert(ev.mTarget);
			if(mMembers.count(ev.mTarget)) mMembers[ev.mTarget].role = Role::NONE;
			mRemovedAt[ev.mTarget] = static_cast<int>(mLog.size());	// the index this event takes
			break;
		case Kind::SETTINGS:
		{
			// The routing and who may invite are the ones the room was created with.
			const RsDistantRoomRouting routing = mPolicy.mRouting;
			const uint8_t chords = mPolicy.mMeshChords;
			const Role inviteRole = mPolicy.mInviteRole;
			mPolicy = ev.mPolicy;
			mPolicy.mRouting = routing;
			mPolicy.mInviteRole = inviteRole;
			mPolicy.mMeshChords = chords;
			break;
		}
		case Kind::CLOSE:
			mClosed = true;
			mClosedAt = ev.mSendTime;
			break;
		case Kind::CREATE:
			break;
		}

		// Every event but CREATE (whose name is the room's) carries the
		// nickname of its author.
		auto author = mMembers.find(ev.mAuthor);
		if(!ev.mName.empty() && author != mMembers.end())
			author->second.name = boundedName(ev.mName);
	}

	RsDistantRoomBlob blob;
	blob.mBytes = bytes;
	blob.mTime = nowMs;
	mEventIndex[hash] = static_cast<int>(mLog.size());
	mLog.push_back(blob);
	mPrevOf.push_back(ev.mPrev);
	mLastHash = hash;
	for(const Sha1CheckSum& p : ev.mPrev) mHeads.erase(p);
	mHeads.insert(hash);
	return Verdict::OK;
}

std::vector<size_t> DistantRoomState::eventsAfter(const std::vector<Sha1CheckSum>& heads) const
{
	// Mark the given heads and everything before them; the log order puts an
	// event after the ones it follows, so one pass from the end is enough.
	std::vector<bool> held(mLog.size(), false);
	for(const Sha1CheckSum& h : heads)
	{
		int i = eventIndex(h);
		if(i >= 0) held[static_cast<size_t>(i)] = true;
	}
	for(size_t i = mLog.size(); i-- > 0; )
		if(held[i])
			for(const Sha1CheckSum& p : mPrevOf[i])
			{
				int k = eventIndex(p);
				if(k >= 0) held[static_cast<size_t>(k)] = true;
			}

	std::vector<size_t> after;
	for(size_t i = 0; i < mLog.size(); ++i) if(!held[i]) after.push_back(i);
	return after;
}

DistantRoomState::Verdict DistantRoomState::checkMessage(const RsDistantRoomMsgItem& msg, bool checkPostRight) const
{
	if(msg.mVersion < 1 || msg.mRoomId != mRoomId || msg.mText.empty())
		return Verdict::MALFORMED;

	auto it = mMembers.find(msg.mAuthor);
	if(it == mMembers.end() || !it->second.hasKey) return Verdict::NOT_ALLOWED;

	auto& m = const_cast<RsDistantRoomMsgItem&>(msg);	// serialisation is not const
	if(!verifySignature(&m, msg.mSignature, it->second.key)) return Verdict::BAD_SIGNATURE;

	if(checkPostRight && !mayPost(msg.mAuthor)) return Verdict::NOT_ALLOWED;
	if(seen(msg.mAuthor, msg.mCounter)) return Verdict::DUPLICATE;
	return Verdict::OK;
}

bool DistantRoomState::seen(const RsGxsId& author, uint64_t counter) const
{
	auto f = mSeenFloor.find(author);
	if(f != mSeenFloor.end() && counter <= f->second) return true;
	auto s = mSeen.find(author);
	return s != mSeen.end() && s->second.count(counter);
}

void DistantRoomState::markSeen(const RsGxsId& author, uint64_t counter)
{
	mSeen[author].insert(counter);
}

void DistantRoomState::forgetUpTo(const RsGxsId& author, uint64_t counter)
{
	uint64_t& floor = mSeenFloor[author];
	if(counter > floor) floor = counter;
	auto s = mSeen.find(author);
	if(s == mSeen.end()) return;
	s->second.erase(s->second.begin(), s->second.upper_bound(floor));
}

std::map<RsGxsId, uint64_t> DistantRoomState::recentSeen(const std::map<RsGxsId, uint64_t>& hw) const
{
	std::map<RsGxsId, uint64_t> bits;
	for(const auto& h : hw)
	{
		uint64_t b = 0;
		for(uint64_t k = 0; k < 64 && k < h.second; ++k)
			if(seen(h.first, h.second - k)) b |= uint64_t(1) << k;
		bits[h.first] = b;
	}
	return bits;
}

std::map<RsGxsId, uint64_t> DistantRoomState::highWater() const
{
	std::map<RsGxsId, uint64_t> hw(mSeenFloor);
	for(const auto& s : mSeen)
		if(!s.second.empty() && *s.second.rbegin() > hw[s.first])
			hw[s.first] = *s.second.rbegin();
	return hw;
}
