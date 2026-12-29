/*******************************************************************************
 * libretroshare/src/services: distantroomrouter.cc                            *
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

#include "services/distantroomrouter.h"

#include <algorithm>

#include "util/rsdir.h"

void DistantRoomStarRouter::addRoute(const DistantRoomRoute& route)
{
	mRoutes[route.mRoomId] = route;

	// A member asks for its link to the conductor. The tunnel service keeps it
	// up from then on (it digs again when the tunnel dies) until it is closed.
	if(!route.mIsConductor && linkTo(route, route.mConductorId, false).isNull())
		mToOpen.push_back(std::make_pair(route.mConductorId, route.mOwnId));
}

void DistantRoomStarRouter::removeRoute(const RsDistantRoomId& roomId)
{
	auto r = mRoutes.find(roomId);
	if(r == mRoutes.end()) return;

	if(!r->second.mIsConductor)
	{
		RsGxsTunnelId l = linkTo(r->second, r->second.mConductorId, false);
		if(!l.isNull())
		{
			mToClose.push_back(l);
			mLinks.erase(l);
		}
	}
	mRoutes.erase(r);
}

bool DistantRoomStarRouter::hasRoute(const RsDistantRoomId& roomId) const
{
	return mRoutes.count(roomId) > 0;
}

RsGxsTunnelId DistantRoomStarRouter::linkTo(
        const DistantRoomRoute& route, const RsGxsId& to, bool upOnly ) const
{
	// Conductor: the link a member opened to the room identity. Member: our
	// link to the conductor, the only participant we talk to.
	RsGxsId own, peer;
	if(route.mIsConductor)
	{
		own = route.mConductorId;
		peer = to;
	}
	else
	{
		if(to != route.mConductorId) return RsGxsTunnelId();
		own = route.mOwnId;
		peer = route.mConductorId;
	}

	for(const auto& l : mLinks)
		if(l.second.own == own && l.second.peer == peer && (l.second.up || !upOnly))
			return l.first;
	return RsGxsTunnelId();
}

void DistantRoomStarRouter::broadcast(
        const RsDistantRoomId& roomId, const std::vector<RsGxsId>& recipients,
        const std::vector<uint8_t>& item, uint32_t& sent, uint32_t& skipped )
{
	sent = skipped = 0;
	auto r = mRoutes.find(roomId);
	if(r == mRoutes.end()) return;

	if(!r->second.mIsConductor)
	{
		// The conductor passes it on to the others.
		if(sendTo(roomId, r->second.mConductorId, item)) ++sent;
		else ++skipped;
		return;
	}

	for(const RsGxsId& id : recipients)
		if(sendTo(roomId, id, item)) ++sent;
		else ++skipped;
}

bool DistantRoomStarRouter::sendTo(
        const RsDistantRoomId& roomId, const RsGxsId& to,
        const std::vector<uint8_t>& item )
{
	auto r = mRoutes.find(roomId);
	if(r == mRoutes.end()) return false;

	RsGxsTunnelId l = linkTo(r->second, to, true);
	if(l.isNull()) return false;

	DistantRoomSend s;
	s.mTunnel = l;
	s.mBytes = item;
	mSends.push_back(s);
	return true;
}

bool DistantRoomStarRouter::reachable(const RsDistantRoomId& roomId, const RsGxsId& id) const
{
	auto r = mRoutes.find(roomId);
	return r != mRoutes.end() && !linkTo(r->second, id, true).isNull();
}

std::vector<RsGxsId> DistantRoomStarRouter::peers(const RsDistantRoomId& roomId) const
{
	std::vector<RsGxsId> out;
	auto r = mRoutes.find(roomId);
	if(r == mRoutes.end()) return out;

	const DistantRoomRoute& route = r->second;
	for(const auto& l : mLinks)
	{
		if(!l.second.up) continue;
		if( (route.mIsConductor && l.second.own == route.mConductorId)
		        || (!route.mIsConductor && l.second.own == route.mOwnId
		            && l.second.peer == route.mConductorId) )
			out.push_back(l.second.peer);
	}
	return out;
}

bool DistantRoomStarRouter::serves(const RsGxsId& own, const RsGxsId& peer) const
{
	for(const auto& r : mRoutes)
	{
		const DistantRoomRoute& route = r.second;
		if(route.mIsConductor ? own == route.mConductorId
		                      : own == route.mOwnId && peer == route.mConductorId)
			return true;
	}
	return false;
}

uint32_t DistantRoomStarRouter::linksUp() const
{
	uint32_t n = 0;
	for(const auto& l : mLinks) if(l.second.up) ++n;
	return n;
}

std::vector<RsGxsTunnelId> DistantRoomStarRouter::upLinks() const
{
	std::vector<RsGxsTunnelId> out;
	for(const auto& l : mLinks) if(l.second.up) out.push_back(l.first);
	return out;
}

uint32_t DistantRoomStarRouter::linksWanted() const
{
	// A member's link to the conductor; the conductor waits for its members.
	uint32_t n = 0;
	for(const auto& r : mRoutes)
		if(!r.second.mIsConductor && linkTo(r.second, r.second.mConductorId, true).isNull()) ++n;
	return n;
}

void DistantRoomStarRouter::linkKnown(const RsGxsTunnelId& link, const RsGxsId& own, const RsGxsId& peer)
{
	Link& l = mLinks[link];
	l.own = own;
	l.peer = peer;
}

bool DistantRoomStarRouter::knowsLink(const RsGxsTunnelId& link) const
{
	return mLinks.count(link) > 0;
}

bool DistantRoomStarRouter::linkUp(const RsGxsTunnelId& link)
{
	auto l = mLinks.find(link);
	if(l == mLinks.end() || l->second.up) return false;
	l->second.up = true;
	return true;
}

bool DistantRoomStarRouter::linkDown(const RsGxsTunnelId& link)
{
	auto l = mLinks.find(link);
	if(l == mLinks.end() || !l->second.up) return false;
	l->second.up = false;
	return true;
}

bool DistantRoomStarRouter::resolve(
        const RsGxsTunnelId& link, std::vector<RsDistantRoomId>& roomIds, RsGxsId& from ) const
{
	roomIds.clear();
	auto l = mLinks.find(link);
	if(l == mLinks.end()) return false;

	// A room identity conducts one room; a member's link to it serves that room.
	for(const auto& r : mRoutes)
	{
		const DistantRoomRoute& route = r.second;
		if( (route.mIsConductor && route.mConductorId == l->second.own)
		        || (!route.mIsConductor && route.mOwnId == l->second.own
		            && route.mConductorId == l->second.peer) )
		{
			roomIds.push_back(r.first);
			from = l->second.peer;
			return true;
		}
	}
	return false;
}

void DistantRoomStarRouter::takeWork(
        std::vector<std::pair<RsGxsId,RsGxsId> >& toOpen,
        std::vector<RsGxsTunnelId>& toClose, std::vector<DistantRoomSend>& sends )
{
	toOpen.swap(mToOpen);
	toClose.swap(mToClose);
	sends.swap(mSends);
	mToOpen.clear();
	mToClose.clear();
	mSends.clear();
}

/******************************************************************************/
/* Mesh router                                                                */
/******************************************************************************/

namespace
{
const uint64_t SKIP_NEW_MS         = 30*1000;	/// a ring neighbour whose link does not come up is skipped after this
const uint64_t SKIP_DOWN_MS        = 10*1000;	/// one whose link went down, after this (the tunnel was silent 26 s already)
const uint64_t INITIATOR_GRACE_MS  = 20*1000;	/// the larger identity opens a link after this
const uint64_t REQUEST_RETRY_MS    = 60*1000;	/// a request that gave no link is made again
const uint64_t LINGER_MS           = 60*1000;	/// a link nobody needs stays this long
const uint64_t PROBE_MS            = 15*60*1000;	/// absent members are probed this often, divided by the time scale
const uint64_t PROBE_MIN_MS        = 2*60*1000;
const uint64_t PROBE_WINDOW_MS     = 60*1000;	/// a probe digs this long

/// SHA1 of (room, tag, identity, n): the same on every member.
Sha1CheckSum mix(const RsDistantRoomId& roomId, uint8_t tag, const RsGxsId& id, uint64_t n)
{
	unsigned char buf[RsDistantRoomId::SIZE_IN_BYTES + 1 + RsGxsId::SIZE_IN_BYTES + 8];
	unsigned char* b = buf;
	memcpy(b, roomId.toByteArray(), RsDistantRoomId::SIZE_IN_BYTES);
	b += RsDistantRoomId::SIZE_IN_BYTES;
	*b++ = tag;
	memcpy(b, id.toByteArray(), RsGxsId::SIZE_IN_BYTES);
	b += RsGxsId::SIZE_IN_BYTES;
	for(int k = 0; k < 8; ++k) *b++ = static_cast<unsigned char>(n >> (8*k));
	return RsDirUtil::sha1sum(buf, sizeof(buf));
}

uint64_t firstBytes(const Sha1CheckSum& h, int from)
{
	uint64_t v = 0;
	for(int k = 0; k < 8; ++k) v = (v << 8) | h.toByteArray()[from + k];
	return v;
}

void sortUnique(std::vector<RsGxsId>& v)
{
	std::sort(v.begin(), v.end());
	v.erase(std::unique(v.begin(), v.end()), v.end());
}
}

void DistantRoomMeshRouter::addRoute(const DistantRoomRoute& route)
{
	Room& room = mRooms[route.mRoomId];
	room.route = route;
	sortUnique(room.route.mMembers);
	sortUnique(room.route.mPresent);

	// The rings, over the members online and us.
	const std::vector<RsGxsId>& present = room.route.mPresent;
	std::vector<RsGxsId> on;
	for(const RsGxsId& id : room.route.mMembers)
		if( present.empty() || id == route.mOwnId
		        || std::binary_search(present.begin(), present.end(), id) )
			on.push_back(id);

	room.rings.assign(1, on);
	for(uint8_t c = 1; c <= route.mChords; ++c)
	{
		std::vector<std::pair<Sha1CheckSum, RsGxsId> > keyed;
		for(const RsGxsId& id : on) keyed.push_back(std::make_pair(mix(route.mRoomId, c, id, 0), id));
		std::sort(keyed.begin(), keyed.end());
		std::vector<RsGxsId> ring;
		for(const auto& k : keyed) ring.push_back(k.second);
		room.rings.push_back(ring);
	}
}

void DistantRoomMeshRouter::removeRoute(const RsDistantRoomId& roomId)
{
	auto r = mRooms.find(roomId);
	if(r == mRooms.end()) return;
	const RsGxsId own = r->second.route.mOwnId;
	mRooms.erase(r);

	// Our identity leaves the room: its links go now, unless another room of
	// the same identity needs them.
	for(auto it = mLinks.begin(); it != mLinks.end();)
	{
		bool kept = it->second.own != own;
		for(const auto& o : mRooms)
			if( o.second.route.mOwnId == it->second.own
			        && (o.second.wanted.count(it->second.peer) || isParticipant(o.second, it->second.peer)) )
				kept = true;
		if(kept) ++it;
		else
		{
			mToClose.push_back(it->first);
			mRequested.erase(Pair(it->second.own, it->second.peer));
			mUnwantedSince.erase(Pair(it->second.own, it->second.peer));
			it = mLinks.erase(it);
		}
	}
}

bool DistantRoomMeshRouter::hasRoute(const RsDistantRoomId& roomId) const
{
	return mRooms.count(roomId) > 0;
}

bool DistantRoomMeshRouter::isParticipant(const Room& room, const RsGxsId& id)
{
	const auto& m = room.route.mMembers;
	const auto& g = room.route.mGuests;
	return std::binary_search(m.begin(), m.end(), id)
	        || std::find(g.begin(), g.end(), id) != g.end();
}

const DistantRoomMeshRouter::Link* DistantRoomMeshRouter::linkOf(const Pair& p, RsGxsTunnelId* id) const
{
	for(const auto& l : mLinks)
		if(l.second.own == p.first && l.second.peer == p.second)
		{
			if(id) *id = l.first;
			return &l.second;
		}
	return nullptr;
}

bool DistantRoomMeshRouter::usable(const Room& room, const RsGxsId& peer) const
{
	const Link* l = linkOf(Pair(room.route.mOwnId, peer));
	if(l && l->up) return true;
	if(l && l->wasUp) return mNowMs < l->changedMs + SKIP_DOWN_MS;

	auto w = room.wanted.find(peer);
	uint64_t since = w == room.wanted.end() ? mNowMs : w->second;
	if(l) since = std::max(since, l->changedMs);
	return mNowMs < since + SKIP_NEW_MS;
}

uint64_t DistantRoomMeshRouter::probePeriodMs() const
{
	return std::max<uint64_t>(PROBE_MIN_MS, PROBE_MS/mTimeScale);
}

void DistantRoomMeshRouter::computeWanted(Room& room)
{
	const std::vector<RsGxsId>& m = room.route.mMembers;
	const RsGxsId& own = room.route.mOwnId;
	std::set<RsGxsId> want;
	room.probes.clear();
	room.extras.clear();

	if(room.route.mPassive) {}	// nothing: the members link to us
	else if(!std::binary_search(m.begin(), m.end(), own))
	{
		// Not a member yet: the contacts of the invitation.
		for(const RsGxsId& id : m) if(id != own) want.insert(id);
	}
	else if(!room.rings.empty() && room.rings[0].size() > 1)
	{
		const size_t n = room.rings[0].size();
		if(2 + 2*size_t(room.route.mChords) >= n - 1)
		{
			for(const RsGxsId& id : room.rings[0]) if(id != own) want.insert(id);
		}
		else for(const std::vector<RsGxsId>& ring : room.rings)
		{
			// Each ring, both ways, skipping the neighbours given up on.
			const size_t i = static_cast<size_t>(std::find(ring.begin(), ring.end(), own) - ring.begin());
			if(i == n) continue;
			for(int dir = -1; dir <= 1; dir += 2)
				for(size_t k = 1; k < n; ++k)
				{
					const RsGxsId& p = ring[dir > 0 ? (i + k) % n : (i + n - k) % n];
					want.insert(p);
					if(usable(room, p)) break;
				}
		}

		// A member next to us on several rings counts once: the ones that
		// follow on the last ring make up for it. They accept the link even if
		// they do not want it themselves.
		const size_t target = std::min(n - 1, 2 + 2*size_t(room.route.mChords));
		size_t good = 0;
		for(const RsGxsId& id : want) if(usable(room, id)) ++good;
		const std::vector<RsGxsId>& last = room.rings.back();
		const size_t at = static_cast<size_t>(std::find(last.begin(), last.end(), own) - last.begin());
		for(size_t k = 1; at < n && k < n && good < target; ++k)
		{
			const RsGxsId& p = last[(at + k) % n];
			if(!want.insert(p).second) continue;
			room.extras.insert(p);
			if(usable(room, p)) ++good;
		}

		// Probes: two absent members, for a window each probe period. The
		// window starts at a time of its own on each member.
		const std::vector<RsGxsId>& on = room.rings[0];
		if(!room.route.mPresent.empty() && on.size() < m.size())
		{
			const uint64_t period = probePeriodMs();
			const uint64_t t = mNowMs + firstBytes(mix(room.route.mRoomId, 0, own, 0), 0) % period;
			if(t % period < std::min(PROBE_WINDOW_MS, period/2))
			{
				std::vector<RsGxsId> absent;
				for(const RsGxsId& id : m)
					if(!std::binary_search(on.begin(), on.end(), id)) absent.push_back(id);
				const Sha1CheckSum h = mix(room.route.mRoomId, 0, own, t / period);
				for(int k = 0; k < 2; ++k)
					room.probes.insert(absent[firstBytes(h, 8*k) % absent.size()]);
				want.insert(room.probes.begin(), room.probes.end());
			}
		}
	}

	std::map<RsGxsId, uint64_t> wanted;
	for(const RsGxsId& p : want)
	{
		auto w = room.wanted.find(p);
		wanted[p] = w == room.wanted.end() ? mNowMs : w->second;
	}
	room.wanted.swap(wanted);
}

void DistantRoomMeshRouter::tick(uint64_t nowMs)
{
	mNowMs = nowMs;

	std::map<Pair, uint64_t> wanted;	/// pair -> wanted since (earliest)
	/// an invitee to its contacts, a member to an absent one it probes or to
	/// one on top of its ring neighbours: the other end may not open it
	std::set<Pair> eager;
	for(auto& r : mRooms)
	{
		computeWanted(r.second);
		const auto& m = r.second.route.mMembers;
		const bool joining = !std::binary_search(m.begin(), m.end(), r.second.route.mOwnId);
		for(const auto& w : r.second.wanted)
		{
			const Pair p(r.second.route.mOwnId, w.first);
			auto it = wanted.emplace(p, w.second).first;
			it->second = std::min(it->second, w.second);
			if( joining || r.second.probes.count(w.first)
			        || r.second.extras.count(w.first) ) eager.insert(p);
		}
	}

	// Links to ask for.
	for(const auto& w : wanted)
	{
		const Pair& p = w.first;
		const Link* l = linkOf(p);
		if(l && l->up) continue;
		// Ours and down: the tunnel service digs again. Asked again now and
		// then, as it forgets a tunnel the peer closed.
		if(l && l->opened && nowMs < l->changedMs + REQUEST_RETRY_MS) continue;

		auto rq = mRequested.find(p);
		if(rq != mRequested.end() && nowMs < rq->second + REQUEST_RETRY_MS) continue;

		// The smaller identity opens the link. The other one waits: for the
		// link to come, or to come back if the peer opened it and it went down.
		if(!(p.first < p.second) && !eager.count(p))
		{
			const uint64_t since = l ? std::max(w.second, l->changedMs) : w.second;
			if(nowMs < since + INITIATOR_GRACE_MS) continue;
		}
		mToOpenPairs.push_back(p);
		mRequested[p] = nowMs;
	}

	// Links nobody needs: ours, or from an identity that is no participant.
	for(auto it = mLinks.begin(); it != mLinks.end();)
	{
		const Pair p(it->second.own, it->second.peer);
		bool participant = false;
		for(const auto& r : mRooms)
			if(r.second.route.mOwnId == p.first && isParticipant(r.second, p.second))
				participant = true;

		if(wanted.count(p) || (!it->second.opened && participant))
		{
			mUnwantedSince.erase(p);
			++it;
			continue;
		}
		const uint64_t since = mUnwantedSince.emplace(p, nowMs).first->second;
		if(nowMs < since + LINGER_MS)
		{
			++it;
			continue;
		}
		mToClose.push_back(it->first);
		mUnwantedSince.erase(p);
		mRequested.erase(p);
		it = mLinks.erase(it);
	}
}

void DistantRoomMeshRouter::broadcast(
        const RsDistantRoomId& roomId, const std::vector<RsGxsId>& recipients,
        const std::vector<uint8_t>& item, uint32_t& sent, uint32_t& skipped )
{
	// Only the recipients we link to: they pass it on.
	sent = skipped = 0;
	for(const RsGxsId& id : recipients)
		if(sendTo(roomId, id, item)) ++sent;
}

bool DistantRoomMeshRouter::sendTo(
        const RsDistantRoomId& roomId, const RsGxsId& to, const std::vector<uint8_t>& item )
{
	auto r = mRooms.find(roomId);
	if(r == mRooms.end()) return false;

	RsGxsTunnelId id;
	const Link* l = linkOf(Pair(r->second.route.mOwnId, to), &id);
	if(!l || !l->up) return false;

	DistantRoomSend s;
	s.mTunnel = id;
	s.mBytes = item;
	mSends.push_back(s);
	return true;
}

bool DistantRoomMeshRouter::reachable(const RsDistantRoomId& roomId, const RsGxsId& id) const
{
	auto r = mRooms.find(roomId);
	if(r == mRooms.end()) return false;
	const Link* l = linkOf(Pair(r->second.route.mOwnId, id));
	return l && l->up;
}

std::vector<RsGxsId> DistantRoomMeshRouter::peers(const RsDistantRoomId& roomId) const
{
	std::vector<RsGxsId> out;
	auto r = mRooms.find(roomId);
	if(r == mRooms.end()) return out;
	for(const auto& l : mLinks)
		if( l.second.up && l.second.own == r->second.route.mOwnId
		        && isParticipant(r->second, l.second.peer) )
			out.push_back(l.second.peer);
	return out;
}

uint32_t DistantRoomMeshRouter::linksUp() const
{
	uint32_t n = 0;
	for(const auto& l : mLinks) if(l.second.up) ++n;
	return n;
}

std::vector<RsGxsTunnelId> DistantRoomMeshRouter::upLinks() const
{
	std::vector<RsGxsTunnelId> out;
	for(const auto& l : mLinks) if(l.second.up) out.push_back(l.first);
	return out;
}

uint32_t DistantRoomMeshRouter::linksWanted() const
{
	std::set<Pair> down;
	for(const auto& r : mRooms)
		for(const auto& w : r.second.wanted)
		{
			const Pair p(r.second.route.mOwnId, w.first);
			const Link* l = linkOf(p);
			if(!l || !l->up) down.insert(p);
		}
	return static_cast<uint32_t>(down.size());
}

bool DistantRoomMeshRouter::serves(const RsGxsId& own, const RsGxsId&) const
{
	for(const auto& r : mRooms)
		if(r.second.route.mOwnId == own) return true;
	return false;
}

void DistantRoomMeshRouter::linkKnown(const RsGxsTunnelId& link, const RsGxsId& own, const RsGxsId& peer)
{
	auto it = mLinks.find(link);
	if(it == mLinks.end())
	{
		it = mLinks.emplace(link, Link()).first;
		it->second.changedMs = mNowMs;
	}
	it->second.own = own;
	it->second.peer = peer;
	if(mRequested.count(Pair(own, peer))) it->second.opened = true;
}

bool DistantRoomMeshRouter::knowsLink(const RsGxsTunnelId& link) const
{
	return mLinks.count(link) > 0;
}

bool DistantRoomMeshRouter::linkUp(const RsGxsTunnelId& link)
{
	auto l = mLinks.find(link);
	if(l == mLinks.end() || l->second.up) return false;
	l->second.up = true;
	l->second.wasUp = true;
	l->second.changedMs = mNowMs;
	return true;
}

bool DistantRoomMeshRouter::linkDown(const RsGxsTunnelId& link)
{
	auto l = mLinks.find(link);
	if(l == mLinks.end() || !l->second.up) return false;
	l->second.up = false;
	l->second.changedMs = mNowMs;
	return true;
}

bool DistantRoomMeshRouter::resolve(
        const RsGxsTunnelId& link, std::vector<RsDistantRoomId>& roomIds, RsGxsId& from ) const
{
	// A link joins two identities, whatever the rooms they share: every room of
	// our identity, the item says which one.
	roomIds.clear();
	auto l = mLinks.find(link);
	if(l == mLinks.end()) return false;
	for(const auto& r : mRooms)
		if(r.second.route.mOwnId == l->second.own) roomIds.push_back(r.first);
	from = l->second.peer;
	return !roomIds.empty();
}

void DistantRoomMeshRouter::takeWork(
        std::vector<std::pair<RsGxsId,RsGxsId> >& toOpen,
        std::vector<RsGxsTunnelId>& toClose, std::vector<DistantRoomSend>& sends )
{
	// toOpen holds (peer, own), as the tunnel service asks for them.
	toOpen.clear();
	for(const Pair& p : mToOpenPairs) toOpen.push_back(std::make_pair(p.second, p.first));
	mToOpenPairs.clear();
	toClose.swap(mToClose);
	sends.swap(mSends);
	mToClose.clear();
	mSends.clear();
}

/******************************************************************************/
/* Both routers                                                               */
/******************************************************************************/

DistantRoomRouter& DistantRoomRouters::of(const RsDistantRoomId& roomId)
{
	if(mMesh.hasRoute(roomId)) return mMesh;
	return mStar;
}

const DistantRoomRouter& DistantRoomRouters::of(const RsDistantRoomId& roomId) const
{
	if(mMesh.hasRoute(roomId)) return mMesh;
	return mStar;
}

void DistantRoomRouters::addRoute(const DistantRoomRoute& route)
{
	if(route.mMesh) mMesh.addRoute(route);
	else mStar.addRoute(route);
}

void DistantRoomRouters::removeRoute(const RsDistantRoomId& roomId)
{
	mStar.removeRoute(roomId);
	mMesh.removeRoute(roomId);
}

bool DistantRoomRouters::hasRoute(const RsDistantRoomId& roomId) const
{
	return mStar.hasRoute(roomId) || mMesh.hasRoute(roomId);
}

void DistantRoomRouters::broadcast(
        const RsDistantRoomId& roomId, const std::vector<RsGxsId>& recipients,
        const std::vector<uint8_t>& item, uint32_t& sent, uint32_t& skipped )
{
	of(roomId).broadcast(roomId, recipients, item, sent, skipped);
}

bool DistantRoomRouters::sendTo(
        const RsDistantRoomId& roomId, const RsGxsId& to, const std::vector<uint8_t>& item )
{
	return of(roomId).sendTo(roomId, to, item);
}

bool DistantRoomRouters::reachable(const RsDistantRoomId& roomId, const RsGxsId& id) const
{
	return of(roomId).reachable(roomId, id);
}

std::vector<RsGxsId> DistantRoomRouters::peers(const RsDistantRoomId& roomId) const
{
	return of(roomId).peers(roomId);
}

uint32_t DistantRoomRouters::linksUp() const
{
	return mStar.linksUp() + mMesh.linksUp();
}

uint32_t DistantRoomRouters::linksWanted() const
{
	return mStar.linksWanted() + mMesh.linksWanted();
}

std::vector<RsGxsTunnelId> DistantRoomRouters::upLinks() const
{
	std::vector<RsGxsTunnelId> out = mStar.upLinks();
	std::vector<RsGxsTunnelId> m = mMesh.upLinks();
	out.insert(out.end(), m.begin(), m.end());
	return out;
}

void DistantRoomRouters::tick(uint64_t nowMs)
{
	mStar.tick(nowMs);
	mMesh.tick(nowMs);
}

void DistantRoomRouters::setTimeScale(uint32_t factor)
{
	mStar.setTimeScale(factor);
	mMesh.setTimeScale(factor);
}

bool DistantRoomRouters::serves(const RsGxsId& own, const RsGxsId& peer) const
{
	return mStar.serves(own, peer) || mMesh.serves(own, peer);
}

void DistantRoomRouters::linkKnown(const RsGxsTunnelId& link, const RsGxsId& own, const RsGxsId& peer)
{
	// A link of no room yet (a member who comes back before we load it, say)
	// goes to the star router, as before there were two.
	if(!mStar.serves(own, peer) && mMesh.serves(own, peer)) mMesh.linkKnown(link, own, peer);
	else mStar.linkKnown(link, own, peer);
}

bool DistantRoomRouters::knowsLink(const RsGxsTunnelId& link) const
{
	return mStar.knowsLink(link) || mMesh.knowsLink(link);
}

bool DistantRoomRouters::linkUp(const RsGxsTunnelId& link)
{
	const bool a = mStar.linkUp(link);
	const bool b = mMesh.linkUp(link);
	return a || b;
}

bool DistantRoomRouters::linkDown(const RsGxsTunnelId& link)
{
	const bool a = mStar.linkDown(link);
	const bool b = mMesh.linkDown(link);
	return a || b;
}

bool DistantRoomRouters::resolve(
        const RsGxsTunnelId& link, std::vector<RsDistantRoomId>& roomIds, RsGxsId& from ) const
{
	return mStar.resolve(link, roomIds, from) || mMesh.resolve(link, roomIds, from);
}

void DistantRoomRouters::takeWork(
        std::vector<std::pair<RsGxsId,RsGxsId> >& toOpen,
        std::vector<RsGxsTunnelId>& toClose, std::vector<DistantRoomSend>& sends )
{
	mStar.takeWork(toOpen, toClose, sends);
	std::vector<std::pair<RsGxsId,RsGxsId> > o;
	std::vector<RsGxsTunnelId> c;
	std::vector<DistantRoomSend> s;
	mMesh.takeWork(o, c, s);
	toOpen.insert(toOpen.end(), o.begin(), o.end());
	toClose.insert(toClose.end(), c.begin(), c.end());
	sends.insert(sends.end(), s.begin(), s.end());
}
