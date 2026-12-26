/*******************************************************************************
 * libretroshare/src/services: distantroomstate.h                              *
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
#include <set>
#include <string>
#include <vector>

#include "retroshare/rsdistantrooms.h"
#include "rsitems/rsdistantroomitems.h"

/**
 * State of one room as the result of its signed change log, and the checks of
 * incoming events and messages. No network, no locking: the service owns it.
 *
 * Every member computes the same state from the same log, so that the rules
 * do not depend on the conductor:
 *  - an event is accepted if its signature is its author's, its author has the
 *    right under the state before it, and every hash in mPrev is an event
 *    already in the log (CREATE: none);
 *  - a message is accepted if its author is a member with the post right (on
 *    the conductor, see checkMessage()), the signature is the author's, and
 *    (author, counter) was not seen before.
 * The order of the log is the order of acceptance, which in a hosted room is
 * the conductor's order. In a mesh room it is the order of arrival here: an
 * event follows every head of its author's log, and events made at the same
 * time on two members apply in either order. Their effects commute unless one
 * changes the rights the other needs (a role change and an expulsion by the
 * same admin, say); such a pair may leave members in different states, until
 * a deterministic order of concurrent events is added.
 *
 * Room where plain members invite (mInviteRole below ADMIN): two of them may
 * invite the same identity at the same time, so each of these invitations is
 * good for one JOIN. An invitation by a member is always accepted in the log,
 * so that the members agree on it; it has no effect on an identity that is a
 * member already, or that was expelled and is not invited back by the owner or
 * an admin.
 *
 * CLOSE, by the owner, ends the room: no event and no new message is accepted
 * after it.
 */
class DistantRoomState
{
public:
	enum class Verdict
	{
		OK,
		BAD_SIGNATURE,
		NOT_ALLOWED,
		DUPLICATE,
		BAD_CHAIN,
		MALFORMED
	};

	struct Member
	{
		RsDistantRoomRole role = RsDistantRoomRole::NONE;
		RsTlvPublicRSAKey key;
		bool hasKey = false;
		uint64_t joinedAtMs = 0;	/// when its JOIN (or CREATE) was accepted here
		std::string name;			/// nickname signed in its last event but CREATE
	};

	explicit DistantRoomState(const RsDistantRoomId& roomId) : mRoomId(roomId) {}

	/** Check an event and, if accepted, apply it and append it to the log. */
	Verdict applyEvent(const RsDistantRoomEventItem& ev, const std::vector<uint8_t>& bytes, uint64_t nowMs);

	/**
	 * Check a message without storing it.
	 * @param checkPostRight judge the post right under the current state. The
	 *	conductor does, when it accepts the message. A member does not: it gets
	 *	old messages in catch-ups, posted before a change of role or policy that
	 *	the current state would hold against them. It checks the signature, and
	 *	that the author is or was a member.
	 */
	Verdict checkMessage(const RsDistantRoomMsgItem& msg, bool checkPostRight = true) const;

	/** Record an accepted message as seen. */
	void markSeen(const RsGxsId& author, uint64_t counter);
	bool seen(const RsGxsId& author, uint64_t counter) const;

	/** Forget seen counters up to this one (messages dropped by retention). */
	void forgetUpTo(const RsGxsId& author, uint64_t counter);

	bool initialised() const { return !mLog.empty(); }
	bool mesh() const { return mPolicy.mRouting == RsDistantRoomRouting::MESH; }
	const RsDistantRoomId& roomId() const { return mRoomId; }
	const std::string& name() const { return mName; }
	const RsDistantRoomPolicy& policy() const { return mPolicy; }
	const RsGxsId& owner() const { return mOwner; }
	const RsGxsId& conductorId() const { return mConductorId; }
	const RsTlvPublicRSAKey& conductorKey() const { return mConductorKey; }
	const std::map<RsGxsId, Member>& members() const { return mMembers; }
	/// nickname a member signed in its last event but CREATE; empty if none
	std::string nameOf(const RsGxsId& id) const;
	RsDistantRoomRole roleOf(const RsGxsId& id) const;
	bool isMember(const RsGxsId& id) const { return roleOf(id) != RsDistantRoomRole::NONE; }
	bool isInvited(const RsGxsId& id) const { return mInvites.count(id) > 0; }
	std::vector<RsGxsId> invitees() const;
	/// Index in the log of the EXPEL or LEAVE that removed id, -1 if it was not removed
	/// (or joined again since).
	int removedAt(const RsGxsId& id) const;
	bool canSeeMembers(RsDistantRoomRole role) const;
	bool mayPost(const RsGxsId& id) const;
	bool mayInvite(RsDistantRoomRole role) const;
	/// An INVITE of target signed by a member of that role would let it join.
	bool inviteCounts(RsDistantRoomRole role, const RsGxsId& target) const;
	/// the owner closed the room
	bool closed() const { return mClosed; }
	/// send time of the CLOSE, seconds, the owner's clock
	uint64_t closedAt() const { return mClosedAt; }

	/** The log: serialised events in order, with the time each was accepted. */
	const std::vector<RsDistantRoomBlob>& log() const { return mLog; }
	const Sha1CheckSum& lastHash() const { return mLastHash; }
	/** Events no other event follows, sorted. */
	std::vector<Sha1CheckSum> heads() const { return std::vector<Sha1CheckSum>(mHeads.begin(), mHeads.end()); }
	/** Indexes in the log of the events that are neither one of these heads nor
	 *  before one; heads we do not know are ignored. */
	std::vector<size_t> eventsAfter(const std::vector<Sha1CheckSum>& heads) const;
	bool hasEvent(const Sha1CheckSum& h) const { return mEventIndex.count(h) > 0; }
	/** Index in the log of an event, or -1. */
	int eventIndex(const Sha1CheckSum& h) const;
	/** Highest message counter seen per author. */
	std::map<RsGxsId, uint64_t> highWater() const;
	/** Per author of hw: bit k set if counter hw - k was seen (k < 64). */
	std::map<RsGxsId, uint64_t> recentSeen(const std::map<RsGxsId, uint64_t>& hw) const;
	/** Per author: every counter at or below this one counts as seen. */
	const std::map<RsGxsId, uint64_t>& floors() const { return mSeenFloor; }

	static bool verifyKey(const RsTlvPublicRSAKey& key, const RsGxsId& id);
	static bool verifySignature(RsItem* item, const RsTlvKeySignature& sig, const RsTlvPublicRSAKey& key);

private:
	Verdict checkRights(const RsDistantRoomEventItem& ev) const;

	RsDistantRoomId mRoomId;
	std::string mName;
	RsDistantRoomPolicy mPolicy;
	RsGxsId mOwner;
	RsGxsId mConductorId;
	RsTlvPublicRSAKey mConductorKey;
	std::map<RsGxsId, Member> mMembers;			/// every identity that was a member, role NONE once gone
	/// pending invitations: invitee -> INVITE hashes (the last one only, where admins alone invite)
	std::map<RsGxsId, std::set<Sha1CheckSum> > mInvites;
	std::set<RsGxsId> mExpelled;				/// expelled, and not joined again since
	std::map<RsGxsId, int> mRemovedAt;			/// expelled members and invitees, members who left
	bool mClosed = false;
	uint64_t mClosedAt = 0;

	std::vector<RsDistantRoomBlob> mLog;
	std::map<Sha1CheckSum, int> mEventIndex;
	Sha1CheckSum mLastHash;
	std::set<Sha1CheckSum> mHeads;
	std::vector<std::vector<Sha1CheckSum> > mPrevOf;	/// per log index

	/// per author: counters seen above mSeenFloor
	std::map<RsGxsId, std::set<uint64_t> > mSeen;
	std::map<RsGxsId, uint64_t> mSeenFloor;
};
