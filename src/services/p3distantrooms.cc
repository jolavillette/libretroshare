/*******************************************************************************
 * libretroshare/src/services: p3distantrooms.cc                               *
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

#include "services/p3distantrooms.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <limits>
#include <thread>

#include "rsitems/rsdistantroomitems.h"
#include "serialiser/rsserial.h"
#include "services/p3idservice.h"
#include "util/rsbase64.h"
#include "util/rsdebug.h"
#include "util/rsdir.h"

RsDistantRooms* rsDistantRooms = nullptr;

RsDistantRooms::~RsDistantRooms() = default;

using Kind = RsDistantRoomEventKind;
using Role = RsDistantRoomRole;

namespace
{
const uint64_t HELLO_PERIOD_MS     = 30*1000;	/// divided by the time scale
const uint64_t PENDING_MAX_MS      = 20*1000;	/// an item waits this long for the event it needs
const size_t   PENDING_MAX_ITEMS   = 1000;
const uint64_t PURGE_PERIOD_MS     = 5*1000;
const uint64_t LINK_CHECK_MS       = 10*1000;
const uint64_t ROUTER_TICK_MS      = 1000;
const uint64_t LINK_POLL_MS        = 5000;	/// links asked from the tunnel service
const uint64_t HELLO_ANSWER_MS     = 2000;	/// mesh: at most one HELLO out of turn per neighbour
const uint32_t FULL_HELLO_EVERY    = 10;	/// mesh: one periodic HELLO in this many names every author
const uint64_t CHANGED_PERIODS     = 3;		/// mesh: a partial HELLO names the authors changed within this many HELLO periods
const uint64_t PRESENCE_PERIOD_MS  = 120*1000;	/// mesh: presence announce, divided by the time scale
const uint64_t PRESENCE_TTL_MS     = 300*1000;	/// mesh: a member not heard of for this long is away
const uint64_t PRESENCE_RETRY_MS   = 5000;	/// our announce could not be signed: tried again
const uint64_t LEAVE_GIVE_UP_MS    = 7*24*3600*1000ULL;	/// a room left is forgotten after this even if no node got our LEAVE, divided by the time scale
const uint64_t CLOSED_KEEP_MS      = 7*24*3600*1000ULL;	/// a closed room hands its CLOSE to the members who come back this long, divided by the time scale
const int      OWN_KEY_WAIT_STEPS  = 100;		/// 100 ms each: a new identity reaches the cache in a few seconds
/// Own counters a node may use between two saves of its configuration: after a
/// restart it starts past them, so that a crash never makes it use one twice,
/// even if the clock went back (see loadList()).
const uint64_t OWN_COUNTER_SKIP    = 1000;
const size_t   PUBLIC_CONTACTS     = 5;		/// members named in the invitation of a public room
/// Creation of hosted rooms; those that exist keep working.
const bool     HOSTED_ROOMS        = false;

uint64_t nowMs()
{
	using namespace std::chrono;
	return static_cast<uint64_t>(
	            duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count() );
}
}

p3DistantRooms::p3DistantRooms(p3IdService* identities) :
    mMtx("p3DistantRooms"), mRouter(new DistantRoomRouters),
    mTimeScale(1), mLastPurgeMs(0), mLastLinkCheckMs(0), mLastRouterTickMs(0), mLastLinkPollMs(0), mRevision(0),
    mQueueMtx("p3DistantRooms incoming"), mTunnels(nullptr),
    mGixs(identities), mIdentity(identities) {}

p3DistantRooms::~p3DistantRooms() = default;

/******************************************************************************/
/* Tunnel client                                                              */
/******************************************************************************/

void p3DistantRooms::connectToGxsTunnelService(RsGxsTunnelService* tunnels)
{
	mTunnels = tunnels;
	tunnels->registerClientService(GXS_TUNNEL_SERVICE_ID, this);
}

bool p3DistantRooms::acceptDataFromPeer(const RsGxsId&, const RsGxsTunnelId&, bool)
{
	return true;	// every item is checked by the room logic
}

void p3DistantRooms::notifyTunnelStatus(const RsGxsTunnelId& tunnelId, uint32_t status)
{
	Incoming i;
	i.tunnel = tunnelId;
	i.isStatus = true;
	i.status = status;

	RS_STACK_MUTEX(mQueueMtx);
	mIncoming.push_back(std::move(i));
}

void p3DistantRooms::receiveData(const RsGxsTunnelId& tunnelId, unsigned char* data, uint32_t size)
{
	Incoming i;
	i.tunnel = tunnelId;
	if(data && size) i.bytes.assign(data, data + size);
	free(data);	// ours, see RsGxsTunnelClientService

	RS_STACK_MUTEX(mQueueMtx);
	mIncoming.push_back(std::move(i));
}

/******************************************************************************/
/* Thread                                                                     */
/******************************************************************************/

void p3DistantRooms::threadTick()
{
	std::this_thread::sleep_for(std::chrono::milliseconds(100));

	std::vector<Incoming> in;
	{
		RS_STACK_MUTEX(mQueueMtx);
		in.swap(mIncoming);
	}

	// Identities behind links we do not know yet, asked without our mutex.
	std::vector<RsGxsTunnelId> unknown;
	{
		RS_STACK_MUTEX(mMtx);
		for(const Incoming& i : in)
			if(!mRouter->knowsLink(i.tunnel)
			        && std::find(unknown.begin(), unknown.end(), i.tunnel) == unknown.end())
				unknown.push_back(i.tunnel);
	}
	std::vector<RsGxsTunnelService::GxsTunnelInfo> learned;
	std::vector<RsGxsTunnelId> learnedIds;
	for(const RsGxsTunnelId& t : unknown)
	{
		RsGxsTunnelService::GxsTunnelInfo info;
		if(mTunnels && mTunnels->getTunnelInfo(t, info))
		{
			learned.push_back(info);
			learnedIds.push_back(t);
		}
	}

	// Links the tunnel service no longer carries. It marks a tunnel down 26 s
	// after the peer falls silent, but tells its clients only when turtle drops
	// the tunnel, a minute or more later: asked here instead.
	std::vector<RsGxsTunnelId> dead;
	const uint64_t pollNow = nowMs();
	if(mTunnels && pollNow >= mLastLinkPollMs + LINK_POLL_MS)
	{
		mLastLinkPollMs = pollNow;
		std::vector<RsGxsTunnelId> up;
		{
			RS_STACK_MUTEX(mMtx);
			up = mRouter->upLinks();
		}
		for(const RsGxsTunnelId& t : up)
		{
			RsGxsTunnelService::GxsTunnelInfo info;
			if( !mTunnels->getTunnelInfo(t, info)
			        || info.tunnel_status != RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK )
				dead.push_back(t);
		}
	}

	{
		RS_STACK_MUTEX(mMtx);
		const uint64_t now = nowMs();

		for(size_t k = 0; k < learned.size(); ++k)
			mRouter->linkKnown(learnedIds[k], learned[k].source_gxs_id, learned[k].destination_gxs_id);

		for(const Incoming& i : in)
		{
			if(i.isStatus)
			{
				if(i.status == RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK)
				{
					if(mRouter->linkUp(i.tunnel))
					{
						onLinkUp(i.tunnel, now);
						stateChanged();	// reachability
					}
				}
				else if(i.status == RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_TUNNEL_DN
				        || i.status == RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_REMOTELY_CLOSED)
				{
					if(mRouter->linkDown(i.tunnel)) stateChanged();
				}
				continue;
			}

			// Data came through it: the link is up.
			if(mRouter->linkUp(i.tunnel))
			{
				onLinkUp(i.tunnel, now);
				stateChanged();
			}

			std::vector<RsDistantRoomId> roomIds;
			RsGxsId from;
			Room* room = mRouter->resolve(i.tunnel, roomIds, from) ? roomOfItem(roomIds, i.bytes) : nullptr;
			if(!room)
			{
				++mStats.mItemsReceived;
				++mStats.mRejectedMalformed;
				continue;
			}
			receiveForRoom(*room, from, i.bytes);
		}

		// After the queued items: the poll is more recent than them.
		for(const RsGxsTunnelId& t : dead)
			if(mRouter->linkDown(t)) stateChanged();

		periodic(now);
	}

	flushWork();

	std::vector<RsGxsId> gone;
	{
		RS_STACK_MUTEX(mMtx);
		gone.swap(mIdentitiesToDelete);
	}
	for(RsGxsId& id : gone) mIdentity->deleteIdentity(id);	// takes a non-const id
}

void p3DistantRooms::flushWork()
{
	std::vector<std::pair<RsGxsId,RsGxsId> > toOpen;
	std::vector<RsGxsTunnelId> toClose;
	std::vector<DistantRoomSend> sends;
	{
		RS_STACK_MUTEX(mMtx);
		mRouter->takeWork(toOpen, toClose, sends);
	}
	if(!mTunnels) return;

	// Sends first: a LEAVE goes out before its link is closed.
	std::vector<RsGxsTunnelId> failed;
	for(const DistantRoomSend& s : sends)
		if(!mTunnels->sendData( s.mTunnel, GXS_TUNNEL_SERVICE_ID, s.mBytes.data(),
		                        static_cast<uint32_t>(s.mBytes.size()) ))
			failed.push_back(s.mTunnel);

	std::vector<std::pair<RsGxsTunnelId, std::pair<RsGxsId,RsGxsId> > > opened;
	for(const auto& o : toOpen)
	{
		RsGxsTunnelId t;
		uint32_t error = 0;
		if(mTunnels->requestSecuredTunnel(o.first, o.second, t, GXS_TUNNEL_SERVICE_ID, error))
			opened.push_back(std::make_pair(t, o));
		else
			RsWarn() << __PRETTY_FUNCTION__ << " cannot ask for a tunnel from " << o.second
			         << " to " << o.first << ", error " << error << ". Will try again." << std::endl;
	}

	for(const RsGxsTunnelId& t : toClose)
		mTunnels->closeExistingTunnel(t, GXS_TUNNEL_SERVICE_ID);

	if(failed.empty() && toOpen.empty()) return;

	RS_STACK_MUTEX(mMtx);
	mStats.mLinksRequested += static_cast<uint32_t>(toOpen.size());
	for(const RsGxsTunnelId& t : failed)
		if(mRouter->linkDown(t)) stateChanged();
	for(const auto& o : opened) mRouter->linkKnown(o.first, o.second.second, o.second.first);
}

void p3DistantRooms::periodic(uint64_t now)
{
	const bool linkCheck = now >= mLastLinkCheckMs + LINK_CHECK_MS;
	if(linkCheck) mLastLinkCheckMs = now;
	if(now >= mLastRouterTickMs + ROUTER_TICK_MS)
	{
		mLastRouterTickMs = now;
		mRouter->tick(now);
	}

	// Rooms we left: forgotten once our LEAVE took effect here, which it does
	// when it comes back from another node, or after a week without that. A
	// room we closed: after it handed the CLOSE out for a week.
	for(auto it = mRooms.begin(); it != mRooms.end();)
	{
		const Room& room = *it->second;
		const uint64_t keep = room.state.closed() ? closedKeepMs() : leaveGiveUpMs();
		if(room.leftAtMs && (removed(room) || now >= room.leftAtMs + keep))
		{
			if(room.isConductor) mIdentitiesToDelete.push_back(room.conductorId);
			mRouter->removeRoute(it->first);
			it = mRooms.erase(it);
			stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
		}
		else ++it;
	}

	for(auto& r : mRooms)
	{
		Room& room = *r.second;

		if(isMesh(room))
		{
			const bool member = room.state.initialised() && room.state.isMember(room.ownId);
			if( member && !removed(room) && !room.leftAtMs && !room.state.closed()
			        && now >= room.nextPresenceMs )
				announcePresence(room, now);

			// Members who came or went: the rings change.
			std::vector<RsGxsId> present = presentMembers(room, now);
			if(present != room.presentRouted)
			{
				room.presentRouted.swap(present);
				if(linked(room, now)) mRouter->addRoute(routeOf(room));
				stateChanged();
			}

			// Closed a week ago: the links of the room go.
			if(room.state.closed() && !linked(room, now) && mRouter->hasRoute(r.first))
				mRouter->removeRoute(r.first);

			if(!removed(room) && !room.state.closed() && now >= room.lastHelloMs + helloPeriodMs())
			{
				room.lastHelloMs = now;
				mRouter->addRoute(routeOf(room));	// nothing is lost if a change missed it
				const bool full = room.helloRounds++ % FULL_HELLO_EVERY == 0;
				const std::vector<RsGxsId> peers = mRouter->peers(r.first);
				for(const RsGxsId& p : peers)
					if(meshPeer(room, p)) sendHello(room, p, now, full);
				// Our JOIN until it takes effect, our LEAVE until it comes back.
				for(RsDistantRoomBlob& b : room.outbox)
				{
					for(const RsGxsId& p : peers) mRouter->sendTo(r.first, p, b.mBytes);
					if(!peers.empty()) b.mTime = now;
				}
			}
		}
		else if(!room.isConductor && linked(room, now))
		{
			// Asks again for the link to the conductor if the first request failed.
			if(linkCheck) mRouter->addRoute(routeOf(room));

			if( mRouter->reachable(r.first, room.conductorId)
			        && now >= room.lastHelloMs + helloPeriodMs() )
			{
				resendOutbox(room, now);
				sendHello(room, room.conductorId, now);
			}
		}

		// Items that waited too long for their event: final verdict.
		for(auto it = room.pending.begin(); it != room.pending.end();)
			if(now >= it->sinceMs + PENDING_MAX_MS)
			{
				handleItem(room, it->from, it->bytes, false, false);
				it = room.pending.erase(it);
			}
			else ++it;
	}

	if(now < mLastPurgeMs + PURGE_PERIOD_MS) return;
	mLastPurgeMs = now;

	// Retention: the conductor keeps messages for absent members, members keep
	// their history; 0 = members keep it in memory only.
	for(auto& r : mRooms)
	{
		Room& room = *r.second;
		if(!room.state.initialised()) continue;

		const uint64_t secs = room.isConductor ? room.state.policy().mRetentionSecs
		                                       : room.state.policy().mHistorySecs;
		if(!secs) continue;
		const uint64_t keepMs = secs*1000/mTimeScale;
		if(now < keepMs) continue;

		bool erased = false;
		for(auto it = room.messages.begin(); it != room.messages.end();)
			if(it->blob.mTime + keepMs < now)
			{
				room.state.forgetUpTo(it->msg.mAuthor, it->msg.mCounter);
				it = room.messages.erase(it);
				erased = true;
			}
			else ++it;

		if(erased) stateChanged(RsConfigMgr::CheckPriority::SAVE_LESS);
	}
}

std::string p3DistantRooms::nameIn(const Room& room, const RsGxsId& id) const
{
	std::string name = room.state.nameOf(id);
	if(name.empty())
	{
		RsIdentityDetails details;
		if(mIdentity->getIdDetails(id, details)) name = details.mNickname;
	}
	return name;
}

uint64_t p3DistantRooms::helloPeriodMs() const
{
	return std::max<uint64_t>(1000, HELLO_PERIOD_MS/mTimeScale);
}

uint64_t p3DistantRooms::presencePeriodMs() const
{
	return std::max<uint64_t>(5000, PRESENCE_PERIOD_MS/mTimeScale);
}

uint64_t p3DistantRooms::presenceTtlMs() const
{
	return std::max<uint64_t>(15000, PRESENCE_TTL_MS/mTimeScale);
}

uint64_t p3DistantRooms::leaveGiveUpMs() const
{
	return LEAVE_GIVE_UP_MS/mTimeScale;
}

uint64_t p3DistantRooms::closedKeepMs() const
{
	return CLOSED_KEEP_MS/mTimeScale;
}

void p3DistantRooms::onLinkUp(const RsGxsTunnelId& tunnel, uint64_t now)
{
	std::vector<RsDistantRoomId> roomIds;
	RsGxsId from;
	if(!mRouter->resolve(tunnel, roomIds, from)) return;

	for(const RsDistantRoomId& roomId : roomIds)
	{
		Room* room = findRoom(roomId);
		if(!room || removed(*room)) continue;

		if(isMesh(*room))
		{
			// A neighbour: our JOIN if it has not taken effect, our LEAVE if it
			// has not come back, then what we hold.
			if(!meshPeer(*room, from)) continue;
			for(const RsDistantRoomBlob& b : room->outbox) mRouter->sendTo(roomId, from, b.mBytes);
			sendHello(*room, from, now);
			// Who is online, as we know it.
			for(const auto& p : room->presence)
				if( p.first != from && !p.second.bytes.empty()
				        && now <= p.second.heardMs + presenceTtlMs()
				        && mRouter->sendTo(roomId, from, p.second.bytes) )
					++mStats.mPresenceSent;
			continue;
		}
		if(room->isConductor || from != room->conductorId) continue;

		// What never left (a JOIN made while the link was down) goes before HELLO:
		// the conductor answers the HELLO of members only.
		resendOutbox(*room, now);
		sendHello(*room, room->conductorId, now);
	}
}

/******************************************************************************/
/* Room logic                                                                 */
/******************************************************************************/

p3DistantRooms::Room* p3DistantRooms::findRoom(const RsDistantRoomId& roomId)
{
	auto it = mRooms.find(roomId);
	return it == mRooms.end() ? nullptr : it->second.get();
}

p3DistantRooms::Room* p3DistantRooms::openRoom(const RsDistantRoomId& roomId)
{
	Room* room = findRoom(roomId);
	return room && !room->leftAtMs ? room : nullptr;
}

p3DistantRooms::Room* p3DistantRooms::roomOfItem(
        const std::vector<RsDistantRoomId>& roomIds, const std::vector<uint8_t>& bytes )
{
	if(roomIds.size() == 1) return findRoom(roomIds[0]);

	// A link of several rooms: the item names its room.
	std::unique_ptr<RsItem> item( RsDistantRoomCodec::fromBytes(
	                                  bytes.data(), static_cast<uint32_t>(bytes.size()) ) );
	auto* ri = dynamic_cast<RsDistantRoomItem*>(item.get());
	if(!ri || std::find(roomIds.begin(), roomIds.end(), ri->mRoomId) == roomIds.end())
		return nullptr;
	return findRoom(ri->mRoomId);
}

bool p3DistantRooms::isMesh(const Room& room)
{
	return room.state.initialised() ? room.state.mesh()
	                                : room.routing == RsDistantRoomRouting::MESH;
}

bool p3DistantRooms::meshPeer(const Room& room, const RsGxsId& id)
{
	if(room.state.initialised() && room.state.isMember(room.ownId))
		return room.state.isPublic() || room.state.isMember(id) || room.state.isInvited(id);
	// Not a member yet: the contacts of the invitation, or any member.
	return std::find(room.contacts.begin(), room.contacts.end(), id) != room.contacts.end()
	        || room.state.isMember(id);
}

DistantRoomRoute p3DistantRooms::routeOf(const Room& room) const
{
	DistantRoomRoute r;
	r.mRoomId = room.state.roomId();
	r.mIsConductor = room.isConductor;
	r.mOwnId = room.ownId;
	r.mConductorId = room.conductorId;

	r.mMesh = isMesh(room);
	if(!r.mMesh) return r;
	r.mPassive = room.state.closed();

	if(room.state.initialised() && room.state.isMember(room.ownId))
	{
		r.mChords = room.state.policy().mMeshChords;
		for(const auto& m : room.state.members())
			if(m.second.role != Role::NONE) r.mMembers.push_back(m.first);
		r.mGuests = room.state.invitees();
		r.mPresent = presentMembers(room, nowMs());
	}
	else r.mMembers = room.contacts;	// until our JOIN takes effect
	return r;
}

void p3DistantRooms::count(Verdict v)
{
	switch(v)
	{
	case Verdict::OK:            break;
	case Verdict::BAD_SIGNATURE: ++mStats.mRejectedBadSignature; break;
	case Verdict::NOT_ALLOWED:   ++mStats.mRejectedNotAllowed; break;
	case Verdict::DUPLICATE:     ++mStats.mRejectedDuplicate; break;
	case Verdict::BAD_CHAIN:     ++mStats.mRejectedBadChain; break;
	case Verdict::MALFORMED:     ++mStats.mRejectedMalformed; break;
	}
}

bool p3DistantRooms::sign(RsItem* item, RsTlvKeySignature& signature, const RsGxsId& id)
{
	std::vector<uint8_t> b = RsDistantRoomCodec::toBytes(item, RsSerializationFlags::SIGNATURE);
	uint32_t error = 0;
	return !b.empty()
	        && mGixs->signData(b.data(), static_cast<uint32_t>(b.size()), id, signature, error);
}

bool p3DistantRooms::makeEvent(Room& room, RsDistantRoomEventItem& ev, std::vector<uint8_t>& bytes)
{
	ev.mRoomId = room.state.roomId();
	ev.mAuthor = room.ownId;
	ev.mCounter = ++room.ownCounter;
	ev.mSendTime = static_cast<uint64_t>(time(nullptr));
	if(ev.mKind != Kind::CREATE && ev.mPrev.empty())
	{
		if(isMesh(room)) ev.mPrev = room.state.heads();
		else ev.mPrev.push_back(room.state.lastHash());
	}
	// Every event but CREATE carries its author's nickname, so that members
	// who do not know the identity can name it.
	if(ev.mKind != Kind::CREATE && ev.mName.empty())
	{
		RsIdentityDetails details;
		if(mIdentity->getIdDetails(room.ownId, details)) ev.mName = details.mNickname;
	}

	if(!sign(&ev, ev.mSignature, room.ownId)) return false;
	bytes = RsDistantRoomCodec::toBytes(&ev);
	return !bytes.empty();
}

bool p3DistantRooms::submitOwnEvent(Room& room, RsDistantRoomEventItem& ev, Sha1CheckSum* hash)
{
	if(!room.state.initialised()) return false;

	std::vector<uint8_t> bytes;
	if(!makeEvent(room, ev, bytes)) return false;
	const uint64_t now = nowMs();

	if(room.isConductor || isMesh(room))
	{
		Verdict v = room.state.applyEvent(ev, bytes, now);
		if(v != Verdict::OK) return false;
		forwardEvent(room, ev, bytes);
		if(isMesh(room)) meshEventApplied(room);
	}
	else
	{
		// The conductor orders the log: the event takes effect here when it
		// comes back. Check now that it would be accepted.
		DistantRoomState trial(room.state);
		if(trial.applyEvent(ev, bytes, now) != Verdict::OK) return false;

		RsDistantRoomBlob b;
		b.mBytes = bytes;
		if(mRouter->sendTo(room.state.roomId(), room.conductorId, bytes)) b.mTime = now;
		room.outbox.push_back(b);
	}

	if(hash) *hash = RsDirUtil::sha1sum(bytes.data(), bytes.size());
	stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	return true;
}

void p3DistantRooms::storeMessage(
        Room& room, const RsDistantRoomMsgItem& msg, const std::vector<uint8_t>& bytes, uint64_t now )
{
	StoredMsg m;
	m.blob.mBytes = bytes;
	m.blob.mTime = now;
	m.msg.mAuthor = msg.mAuthor;
	m.msg.mCounter = msg.mCounter;
	m.msg.mSendTime = static_cast<rstime_t>(msg.mSendTime);
	m.msg.mRecvTime = static_cast<rstime_t>(now);
	m.msg.mText = msg.mText;
	room.messages.push_back(std::move(m));
	room.authorChangedMs[msg.mAuthor] = now;
	stateChanged();
}

std::vector<RsGxsId> p3DistantRooms::recipients(
        const Room& room, const RsGxsId& except, const RsGxsId& except2 ) const
{
	std::vector<RsGxsId> to;
	for(const auto& m : room.state.members())
		if( m.second.role != Role::NONE && m.first != room.ownId
		        && m.first != except && m.first != except2 )
			to.push_back(m.first);
	return to;
}

void p3DistantRooms::forwardEvent(
        Room& room, const RsDistantRoomEventItem& ev, const std::vector<uint8_t>& bytes,
        const RsGxsId& from )
{
	// Mesh: invitees get the events too, they are on their way in.
	std::vector<RsGxsId> to = recipients(room, from);
	if(isMesh(room))
		for(const RsGxsId& g : room.state.invitees())
			if(g != from) to.push_back(g);

	// The member who leaves or is expelled learns it too.
	const RsGxsId gone = ev.mKind == Kind::EXPEL ? ev.mTarget
	                   : ev.mKind == Kind::LEAVE ? ev.mAuthor : RsGxsId();
	if(!gone.isNull() && gone != room.ownId && std::find(to.begin(), to.end(), gone) == to.end())
		to.push_back(gone);

	uint32_t sent = 0, skipped = 0;
	mRouter->broadcast(room.state.roomId(), to, bytes, sent, skipped);
	mStats.mForwarded += sent;
	mStats.mQueued += skipped;
}

void p3DistantRooms::forwardMessage(
        Room& room, const RsGxsId& author, const std::vector<uint8_t>& bytes, const RsGxsId& from )
{
	uint32_t sent = 0, skipped = 0;
	mRouter->broadcast(room.state.roomId(), recipients(room, author, from), bytes, sent, skipped);
	if(room.isConductor || isMesh(room))
	{
		mStats.mForwarded += sent;
		mStats.mQueued += skipped;
	}
}

void p3DistantRooms::meshEventApplied(Room& room)
{
	const uint64_t now = nowMs();

	// Our JOIN takes effect here once we hold its INVITE; then we say we are
	// online. Our LEAVE waits until it comes back from a neighbour.
	for(const RsDistantRoomBlob& b : room.outbox)
	{
		std::unique_ptr<RsItem> item( RsDistantRoomCodec::fromBytes(
		                                  b.mBytes.data(), static_cast<uint32_t>(b.mBytes.size()) ) );
		auto* ev = dynamic_cast<RsDistantRoomEventItem*>(item.get());
		if(ev && ev->mKind == Kind::JOIN && room.state.applyEvent(*ev, b.mBytes, now) == Verdict::OK)
		{
			forwardEvent(room, *ev, b.mBytes);
			room.nextPresenceMs = 0;
		}
	}
	pruneOutbox(room, 0);

	// Expelled: the links go. Else the ring follows the members; closed, the
	// links others open are served.
	if(!linked(room, now)) mRouter->removeRoute(room.state.roomId());
	else mRouter->addRoute(routeOf(room));
}

void p3DistantRooms::receiveForRoom(Room& room, const RsGxsId& from, const std::vector<uint8_t>& bytes)
{
	if(!handleItem(room, from, bytes, true, !room.isConductor))
	{
		Pending p;
		p.from = from;
		p.bytes = bytes;
		p.sinceMs = nowMs();
		room.pending.push_back(std::move(p));

		if(room.pending.size() > PENDING_MAX_ITEMS)
		{
			handleItem(room, room.pending.front().from, room.pending.front().bytes, false, false);
			room.pending.erase(room.pending.begin());
		}
		return;
	}
	retryPending(room);
}

void p3DistantRooms::retryPending(Room& room)
{
	bool progress = true;
	while(progress && !room.pending.empty())
	{
		progress = false;
		for(auto it = room.pending.begin(); it != room.pending.end();)
			if(handleItem(room, it->from, it->bytes, false, true))
			{
				it = room.pending.erase(it);
				progress = true;
			}
			else ++it;
	}
}

bool p3DistantRooms::handleItem(
        Room& room, const RsGxsId& from, const std::vector<uint8_t>& bytes,
        bool firstTry, bool mayDefer )
{
	if(firstTry) ++mStats.mItemsReceived;

	std::unique_ptr<RsItem> item( RsDistantRoomCodec::fromBytes(
	                                  bytes.data(), static_cast<uint32_t>(bytes.size()) ) );
	auto* ri = dynamic_cast<RsDistantRoomItem*>(item.get());
	if(!ri || ri->mVersion < 1 || ri->mRoomId != room.state.roomId())
	{
		count(Verdict::MALFORMED);
		return true;
	}

	if(auto* ev = dynamic_cast<RsDistantRoomEventItem*>(ri))
		return handleEvent(room, from, *ev, bytes, mayDefer);
	if(auto* msg = dynamic_cast<RsDistantRoomMsgItem*>(ri))
		return handleMessage(room, from, *msg, bytes, mayDefer);
	if(auto* hello = dynamic_cast<RsDistantRoomHelloItem*>(ri))
	{
		handleHello(room, from, *hello);
		return true;
	}
	if(auto* p = dynamic_cast<RsDistantRoomPresenceItem*>(ri))
		return handlePresence(room, from, *p, bytes, mayDefer);

	count(Verdict::MALFORMED);
	return true;
}

bool p3DistantRooms::handleEvent(
        Room& room, const RsGxsId& from, const RsDistantRoomEventItem& ev,
        const std::vector<uint8_t>& bytes, bool mayDefer )
{
	const uint64_t now = nowMs();

	if(isMesh(room))
	{
		// A copy of an event we hold, dropped unchecked. The author of a LEAVE
		// sends it until it comes back: it goes back to it.
		if(room.state.hasEvent(RsDirUtil::sha1sum(bytes.data(), bytes.size())))
		{
			if(ev.mKind == Kind::LEAVE && ev.mAuthor == from)
				mRouter->sendTo(room.state.roomId(), from, bytes);
			++mStats.mDuplicatesDropped;
			return true;
		}

		// Any member passes on any event; an invitee hands over its own JOIN;
		// before we are in, the contacts send us the log.
		const bool fromOk = meshPeer(room, from)
		        && ( !room.state.initialised() || !room.state.isMember(room.ownId)
		             || room.state.isMember(from) || ev.mAuthor == from );
		if(!fromOk)
		{
			if(mayDefer) return false;	// its JOIN has not arrived yet
			count(Verdict::NOT_ALLOWED);
			return true;
		}
		if(!room.state.initialised() && ev.mKind == Kind::CREATE && ev.mTarget != room.conductorId)
		{
			count(Verdict::NOT_ALLOWED);
			return true;
		}

		Verdict v = room.state.applyEvent(ev, bytes, now);
		if(v == Verdict::DUPLICATE)
		{
			++mStats.mDuplicatesDropped;	// came by another way first; known by its hash
			return true;
		}
		if((v == Verdict::BAD_CHAIN || v == Verdict::NOT_ALLOWED) && mayDefer)
			return false;	// an earlier event has not arrived yet
		if(v != Verdict::OK)
		{
			count(v);
			return true;
		}
		if(room.name.empty() || ev.mKind == Kind::CREATE) room.name = room.state.name();
		forwardEvent(room, ev, bytes, from);
		meshEventApplied(room);
		stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
		return true;
	}

	if(room.isConductor)
	{
		// In a star, a member hands over its own events only.
		if(ev.mAuthor != from)
		{
			count(Verdict::NOT_ALLOWED);
			return true;
		}
		Verdict v = room.state.applyEvent(ev, bytes, now);
		if(v == Verdict::DUPLICATE)
		{
			// A member sending again what we hold. A LEAVE goes back: its
			// author sends it until it does.
			if(ev.mKind == Kind::LEAVE) mRouter->sendTo(room.state.roomId(), from, bytes);
			return true;
		}
		if(v != Verdict::OK)
		{
			count(v);
			return true;
		}
		forwardEvent(room, ev, bytes);
		stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
		return true;
	}

	if(from != room.conductorId)
	{
		count(Verdict::NOT_ALLOWED);
		return true;
	}

	// The log must be the room of the invitation, conducted by the identity the
	// invitation named.
	if(!room.state.initialised() && ev.mKind == Kind::CREATE && ev.mTarget != room.conductorId)
	{
		count(Verdict::NOT_ALLOWED);
		return true;
	}

	Verdict v = room.state.applyEvent(ev, bytes, now);
	// The conductor sends an event live and again in a catch-up that crossed it.
	if(v == Verdict::DUPLICATE) return true;
	if((v == Verdict::BAD_CHAIN || v == Verdict::NOT_ALLOWED) && mayDefer)
		return false;	// an earlier event has not arrived yet
	if(v != Verdict::OK)
	{
		count(v);
		return true;
	}

	if(room.name.empty() || ev.mKind == Kind::CREATE) room.name = room.state.name();
	pruneOutbox(room, 0);
	// Expelled, or the room closed: nothing more to say to the conductor, and
	// nothing to get from it.
	if(!linked(room, now)) mRouter->removeRoute(room.state.roomId());
	stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	return true;
}

bool p3DistantRooms::handleMessage(
        Room& room, const RsGxsId& from, const RsDistantRoomMsgItem& msg,
        const std::vector<uint8_t>& bytes, bool mayDefer )
{
	if(isMesh(room))
	{
		// From any member, checked under the current state: an author removed
		// since is refused, even through a member who has not learned it yet.
		if(!room.state.isMember(from))
		{
			if(mayDefer) return false;	// its JOIN has not arrived yet
			count(Verdict::NOT_ALLOWED);
			return true;
		}
		// Came by another way first: a counter is marked seen only once its
		// message was checked, so the copy is not checked again.
		if(room.state.seen(msg.mAuthor, msg.mCounter))
		{
			++mStats.mDuplicatesDropped;
			return true;
		}
		Verdict v = room.state.checkMessage(msg, true);
		if(v == Verdict::NOT_ALLOWED && mayDefer) return false;
		if(v == Verdict::DUPLICATE) return true;
		if(v != Verdict::OK)
		{
			count(v);
			return true;
		}
		room.state.markSeen(msg.mAuthor, msg.mCounter);
		storeMessage(room, msg, bytes, nowMs());
		forwardMessage(room, msg.mAuthor, bytes, from);
		stateChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
		return true;
	}

	if( (room.isConductor && msg.mAuthor != from)
	        || (!room.isConductor && from != room.conductorId) )
	{
		count(Verdict::NOT_ALLOWED);
		return true;
	}

	Verdict v = room.state.checkMessage(msg, room.isConductor);
	if(v == Verdict::NOT_ALLOWED && mayDefer && !room.isConductor)
		return false;	// its author's JOIN has not arrived yet
	// From the conductor, a message sent live and again in a catch-up that
	// crossed it. On the conductor a duplicate is counted: members do not send
	// a message twice within a HELLO period, a replay does.
	if(v == Verdict::DUPLICATE && !room.isConductor) return true;
	if(v != Verdict::OK)
	{
		count(v);
		return true;
	}

	room.state.markSeen(msg.mAuthor, msg.mCounter);
	storeMessage(room, msg, bytes, nowMs());
	if(room.isConductor) forwardMessage(room, msg.mAuthor, bytes);
	stateChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
	return true;
}

void p3DistantRooms::handleHello(Room& room, const RsGxsId& from, const RsDistantRoomHelloItem& hello)
{
	if(isMesh(room))
	{
		if(!room.state.initialised() || removed(room)) return;
		if(meshPeer(room, from)) answerMeshHello(room, from, hello);
		else tellRemoved(room, from, hello);	// expelled while away: it learns it
		return;
	}

	if(room.isConductor)
	{
		if(room.state.isMember(from)) answerHello(room, from, hello);
		else tellRemoved(room, from, hello);	// a JOIN still on its way: nothing for it yet
		return;
	}

	if(from != room.conductorId)
	{
		count(Verdict::NOT_ALLOWED);
		return;
	}

	// The conductor's HELLO: what it holds of ours.
	auto hw = hello.mHighWater.find(room.ownId);
	pruneOutbox(room, hw == hello.mHighWater.end() ? 0 : hw->second);

	// It holds a later message of ours than we know of (our state came back
	// from an older save): our counter goes past it.
	if( hw != hello.mHighWater.end() && hw->second > room.ownCounter
	        && hw->second < std::numeric_limits<uint64_t>::max()/2 )
	{
		room.ownCounter = hw->second;
		stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	}
}

void p3DistantRooms::answerHello(Room& room, const RsGxsId& member, const RsDistantRoomHelloItem& hello)
{
	const RsDistantRoomId& roomId = room.state.roomId();

	// Events after the last one the member holds; all of them if we do not
	// know that one.
	const std::vector<RsDistantRoomBlob>& log = room.state.log();
	size_t start = 0;
	if(!hello.mLastEvent.isNull())
	{
		int i = room.state.eventIndex(hello.mLastEvent);
		start = i >= 0 ? static_cast<size_t>(i) + 1 : 0;
	}
	for(size_t i = start; i < log.size(); ++i)
		if(mRouter->sendTo(roomId, member, log[i].mBytes)) ++mStats.mForwarded;

	// Messages it lacks, from those accepted since it joined.
	auto mi = room.state.members().find(member);
	const uint64_t joined = mi == room.state.members().end() ? 0 : mi->second.joinedAtMs;

	for(const StoredMsg& m : room.messages)
	{
		if(m.msg.mAuthor == member || m.blob.mTime < joined) continue;
		auto h = hello.mHighWater.find(m.msg.mAuthor);
		if(h != hello.mHighWater.end() && m.msg.mCounter <= h->second) continue;
		if(mRouter->sendTo(roomId, member, m.blob.mBytes)) ++mStats.mForwarded;
	}

	sendHello(room, member, nowMs());
}

namespace
{
/// The HELLO says its sender holds the message (author, counter): at or below
/// its high water, and in its recent window if within it.
bool helloHolds(const RsDistantRoomHelloItem& hello, const RsGxsId& author, uint64_t counter)
{
	auto h = hello.mHighWater.find(author);
	if(h == hello.mHighWater.end() || counter > h->second) return false;
	const uint64_t k = h->second - counter;
	if(k >= 64) return true;	// older than the window: a hole there stays
	auto r = hello.mRecent.find(author);
	return r == hello.mRecent.end() || ((r->second >> k) & 1);
}
}

void p3DistantRooms::answerMeshHello(Room& room, const RsGxsId& peer, const RsDistantRoomHelloItem& hello)
{
	const RsDistantRoomId& roomId = room.state.roomId();

	// Events it lacks: those neither among its heads nor before one.
	const std::vector<RsDistantRoomBlob>& log = room.state.log();
	for(size_t i : room.state.eventsAfter(hello.mHeads))
		if(mRouter->sendTo(roomId, peer, log[i].mBytes)) ++mStats.mForwarded;

	// Messages it lacks, from those received here since it joined.
	if(room.state.isMember(peer))
	{
		auto mi = room.state.members().find(peer);
		const uint64_t joined = mi == room.state.members().end() ? 0 : mi->second.joinedAtMs;
		for(const StoredMsg& m : room.messages)
		{
			if(m.msg.mAuthor == peer || m.blob.mTime < joined) continue;
			// A partial HELLO says nothing of the authors it leaves out.
			if(hello.mPartial && !hello.mHighWater.count(m.msg.mAuthor)) continue;
			if(helloHolds(hello, m.msg.mAuthor, m.msg.mCounter)) continue;
			if(mRouter->sendTo(roomId, peer, m.blob.mBytes)) ++mStats.mForwarded;
		}
	}

	// It holds what we lack: our HELLO now, not at the next period, with the
	// authors it named.
	const uint64_t now = nowMs();
	uint64_t& last = room.helloAnsweredMs[peer];
	if(helloHoldsMore(room, hello) && now >= last + HELLO_ANSWER_MS)
	{
		last = now;
		sendHello(room, peer, now, false, &hello);
	}
}

bool p3DistantRooms::helloHoldsMore(const Room& room, const RsDistantRoomHelloItem& hello) const
{
	for(const Sha1CheckSum& h : hello.mHeads)
		if(!room.state.hasEvent(h)) return true;

	const std::map<RsGxsId, uint64_t> ours = room.state.highWater();
	for(const auto& h : hello.mHighWater)
	{
		auto o = ours.find(h.first);
		if(h.first != room.ownId && (o == ours.end() || o->second < h.second)) return true;
	}
	return false;
}

void p3DistantRooms::tellRemoved(Room& room, const RsGxsId& id, const RsDistantRoomHelloItem& hello)
{
	// Expelled while away, or before its JOIN came: it learns it from the log up
	// to the event that removed it, nothing after, and stops calling.
	const int last = room.state.removedAt(id);
	if(last < 0) return;

	const std::vector<RsDistantRoomBlob>& log = room.state.log();
	size_t start = 0;
	if(!hello.mLastEvent.isNull())
	{
		int i = room.state.eventIndex(hello.mLastEvent);
		start = i >= 0 ? static_cast<size_t>(i) + 1 : 0;
	}
	for(size_t i = start; i <= static_cast<size_t>(last) && i < log.size(); ++i)
		if(mRouter->sendTo(room.state.roomId(), id, log[i].mBytes)) ++mStats.mForwarded;
}

bool p3DistantRooms::removed(const Room& room)
{
	return !room.isConductor && room.state.removedAt(room.ownId) >= 0;
}

bool p3DistantRooms::linked(const Room& room, uint64_t now) const
{
	if(removed(room)) return false;
	if(!room.state.closed()) return true;
	if(!room.isConductor && !isMesh(room)) return false;
	return now < room.state.closedAt()*1000 + closedKeepMs();
}

void p3DistantRooms::sendHello(
        Room& room, const RsGxsId& to, uint64_t now, bool full,
        const RsDistantRoomHelloItem* answering )
{
	RsDistantRoomHelloItem h;
	h.mRoomId = room.state.roomId();
	h.mEventCount = static_cast<uint32_t>(room.state.log().size());
	h.mLastEvent = room.state.lastHash();
	h.mHighWater = room.state.highWater();
	const bool mesh = isMesh(room);
	if(mesh)
	{
		if(!full)
		{
			const uint64_t window = CHANGED_PERIODS*helloPeriodMs();
			for(auto it = h.mHighWater.begin(); it != h.mHighWater.end();)
			{
				auto c = room.authorChangedMs.find(it->first);
				if( (c != room.authorChangedMs.end() && now <= c->second + window)
				        || (answering && answering->mHighWater.count(it->first)) )
					++it;
				else it = h.mHighWater.erase(it);
			}
			h.mPartial = true;
		}
		h.mHeads = room.state.heads();
		h.mRecent = room.state.recentSeen(h.mHighWater);
	}

	std::vector<uint8_t> bytes = RsDistantRoomCodec::toBytes(&h);
	if(!bytes.empty() && mRouter->sendTo(room.state.roomId(), to, bytes))
	{
		++mStats.mHelloSent;
		mStats.mHelloBytes += bytes.size();
	}
	// Mesh: the period is the room's, set when the round starts.
	if(!room.isConductor && !mesh) room.lastHelloMs = now;
}

bool p3DistantRooms::handlePresence(
        Room& room, const RsGxsId& from, const RsDistantRoomPresenceItem& p,
        const std::vector<uint8_t>& bytes, bool mayDefer )
{
	if(!isMesh(room) || removed(room))
	{
		count(Verdict::NOT_ALLOWED);
		return true;
	}
	if(!room.state.initialised()) return !mayDefer;	// the log first
	if(!meshPeer(room, from))
	{
		count(Verdict::NOT_ALLOWED);
		return true;
	}

	// The latest announce of each author counts: an older or the same one is
	// dropped before its signature is checked.
	auto e = room.presence.find(p.mAuthor);
	if(e != room.presence.end() && p.mSeq <= e->second.seq)
	{
		++mStats.mDuplicatesDropped;
		return true;
	}

	auto mi = room.state.members().find(p.mAuthor);
	if(mi == room.state.members().end() || mi->second.role == Role::NONE || !mi->second.hasKey)
	{
		if(mayDefer) return false;	// its JOIN has not arrived yet
		count(Verdict::NOT_ALLOWED);
		return true;
	}
	auto& item = const_cast<RsDistantRoomPresenceItem&>(p);	// serialisation is not const
	if(!DistantRoomState::verifySignature(&item, p.mSignature, mi->second.key))
	{
		count(Verdict::BAD_SIGNATURE);
		return true;
	}

	Room::Presence& n = room.presence[p.mAuthor];
	n.seq = p.mSeq;
	n.heardMs = nowMs();
	n.bytes = bytes;

	// Passed on as a message is; periodic() changes the rings if it is news.
	const RsDistantRoomId& roomId = room.state.roomId();
	for(const RsGxsId& peer : mRouter->peers(roomId))
		if( peer != from && peer != p.mAuthor && meshPeer(room, peer)
		        && mRouter->sendTo(roomId, peer, bytes) )
			++mStats.mPresenceSent;
	return true;
}

void p3DistantRooms::announcePresence(Room& room, uint64_t now)
{
	Room::Presence& own = room.presence[room.ownId];

	RsDistantRoomPresenceItem p;
	p.mRoomId = room.state.roomId();
	p.mAuthor = room.ownId;
	p.mSeq = std::max(now, own.seq + 1);
	if(!sign(&p, p.mSignature, room.ownId))
	{
		// The key is not in the cache yet: asked for, tried again soon.
		mGixs->requestPrivateKey(room.ownId);
		room.nextPresenceMs = now + PRESENCE_RETRY_MS;
		return;
	}
	std::vector<uint8_t> bytes = RsDistantRoomCodec::toBytes(&p);
	if(bytes.empty()) return;

	room.nextPresenceMs = now + presencePeriodMs();
	own.seq = p.mSeq;
	own.heardMs = now;
	own.bytes = bytes;

	const RsDistantRoomId& roomId = room.state.roomId();
	for(const RsGxsId& peer : mRouter->peers(roomId))
		if(meshPeer(room, peer) && mRouter->sendTo(roomId, peer, bytes)) ++mStats.mPresenceSent;
}

std::vector<RsGxsId> p3DistantRooms::presentMembers(const Room& room, uint64_t now) const
{
	std::vector<RsGxsId> out;
	bool others = false;
	for(const auto& p : room.presence)
		if( p.first != room.ownId && now <= p.second.heardMs + presenceTtlMs()
		        && room.state.isMember(p.first) )
		{
			out.push_back(p.first);
			others = true;
		}
	if(!others) return out;
	out.insert(std::lower_bound(out.begin(), out.end(), room.ownId), room.ownId);
	return out;
}

void p3DistantRooms::resendOutbox(Room& room, uint64_t now)
{
	// Never sent, or not confirmed for a whole HELLO period.
	for(RsDistantRoomBlob& b : room.outbox)
		if( (b.mTime == 0 || b.mTime + helloPeriodMs() <= now)
		        && mRouter->sendTo(room.state.roomId(), room.conductorId, b.mBytes) )
			b.mTime = now;
}

void p3DistantRooms::pruneOutbox(Room& room, uint64_t confirmedCounter)
{
	bool changed = false;
	for(auto it = room.outbox.begin(); it != room.outbox.end();)
	{
		std::unique_ptr<RsItem> item( RsDistantRoomCodec::fromBytes(
		                                  it->mBytes.data(), static_cast<uint32_t>(it->mBytes.size()) ) );
		bool done = !item;	// unreadable: drop it
		if(dynamic_cast<RsDistantRoomEventItem*>(item.get()))
			done = room.state.hasEvent(RsDirUtil::sha1sum(it->mBytes.data(), it->mBytes.size()));
		else if(auto* msg = dynamic_cast<RsDistantRoomMsgItem*>(item.get()))
			done = msg->mCounter <= confirmedCounter;

		if(done)
		{
			it = room.outbox.erase(it);
			changed = true;
		}
		else ++it;
	}
	if(changed) stateChanged(RsConfigMgr::CheckPriority::SAVE_OFTEN);
}

/******************************************************************************/
/* API                                                                        */
/******************************************************************************/

bool p3DistantRooms::ensureOwnKey(const RsGxsId& id)
{
	for(int i = 0; i < OWN_KEY_WAIT_STEPS; ++i)
	{
		RsTlvPrivateRSAKey privateKey;
		RsTlvPublicRSAKey publicKey;
		if(mGixs->getPrivateKey(id, privateKey) && mGixs->getKey(id, publicKey))
			return true;
		mGixs->requestPrivateKey(id);
		std::this_thread::sleep_for(std::chrono::milliseconds(100));
	}
	RsWarn() << __PRETTY_FUNCTION__ << " the keys of " << id << " are not available." << std::endl;
	return false;
}

bool p3DistantRooms::ownIdOf(const RsDistantRoomId& roomId, RsGxsId& ownId)
{
	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room) return false;
	ownId = room->ownId;
	return true;
}

bool p3DistantRooms::createRoom(
        const std::string& name, const RsGxsId& ownerId,
        const RsDistantRoomPolicy& policy, RsDistantRoomId& roomId )
{
	const bool mesh = policy.mRouting == RsDistantRoomRouting::MESH;
	if(!mesh && !HOSTED_ROOMS)
	{
		RsWarn() << __PRETTY_FUNCTION__ << " hosted rooms are disabled." << std::endl;
		return false;
	}
	if(!mGixs->isOwnId(ownerId) || !ensureOwnKey(ownerId)) return false;

	// The room identity: made for the room, so that members cannot link it to
	// the identities of the host. A mesh room has no conductor: the creation
	// names the owner in its place.
	RsGxsId conductorId = ownerId;
	if( !mesh && ( !mIdentity->createIdentity(conductorId, "room " + name, RsGxsImage(), true)
	               || conductorId.isNull() ) )
		return false;

	RsTlvPublicRSAKey ownerKey, conductorKey;
	if( !ensureOwnKey(conductorId) || !mGixs->getKey(ownerId, ownerKey)
	        || !mGixs->getKey(conductorId, conductorKey) )
	{
		if(!mesh) mIdentity->deleteIdentity(conductorId);
		return false;
	}

	RS_STACK_MUTEX(mMtx);

	const RsDistantRoomId id = RsDistantRoomId::random();
	std::unique_ptr<Room> room(new Room(id));
	room->isConductor = !mesh;
	room->routing = policy.mRouting;
	room->name = name;
	room->ownId = ownerId;
	room->conductorId = conductorId;
	room->conductorKey = conductorKey;

	RsDistantRoomEventItem ev;
	ev.mKind = Kind::CREATE;
	ev.mName = name;
	ev.mTarget = conductorId;
	ev.mPolicy = policy;
	ev.mKey = ownerKey;
	ev.mTargetKey = conductorKey;

	std::vector<uint8_t> bytes;
	if( !makeEvent(*room, ev, bytes)
	        || room->state.applyEvent(ev, bytes, nowMs()) != Verdict::OK )
	{
		RsErr() << __PRETTY_FUNCTION__ << " cannot make the creation event of room " << name << std::endl;
		return false;
	}

	mRouter->addRoute(routeOf(*room));
	mRooms[id] = std::move(room);
	roomId = id;
	stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	return true;
}

bool p3DistantRooms::inviteToRoom(
        const RsDistantRoomId& roomId, const RsGxsId& inviteeId, std::string& invitation )
{
	RsGxsId own;
	if(!ownIdOf(roomId, own) || !ensureOwnKey(own)) return false;

	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room) return false;
	if(room->state.isPublic()) return publicInvitation(*room, invitation);
	if(inviteeId.isNull()) return false;

	RsDistantRoomEventItem ev;
	ev.mKind = Kind::INVITE;
	ev.mTarget = inviteeId;

	Sha1CheckSum inviteHash;
	if(!submitOwnEvent(*room, ev, &inviteHash)) return false;

	RsDistantRoomInvitationItem inv;
	inv.mRoomId = roomId;
	inv.mName = room->state.name();
	inv.mConductorId = room->state.conductorId();
	inv.mConductorKey = room->state.conductorKey();
	inv.mInvitee = inviteeId;
	inv.mInviteEvent = inviteHash;
	if(isMesh(*room))
	{
		// The invitee links to us, and to members we link to in case we are away.
		inv.mRouting = RsDistantRoomRouting::MESH;
		inv.mContacts.push_back(room->ownId);
		for(const RsGxsId& p : mRouter->peers(roomId))
			if(inv.mContacts.size() < 3 && room->state.isMember(p)) inv.mContacts.push_back(p);
	}

	std::vector<uint8_t> bytes = RsDistantRoomCodec::toBytes(&inv);
	if(bytes.empty()) return false;
	RsBase64::encode(bytes.data(), bytes.size(), invitation, true, true);
	return true;
}

bool p3DistantRooms::joinRoom(const std::string& invitation, RsDistantRoomId& roomId)
{
	std::vector<uint8_t> bytes;
	if(RsBase64::decode(invitation, bytes) || bytes.empty()) return false;

	std::unique_ptr<RsItem> item( RsDistantRoomCodec::fromBytes(
	                                  bytes.data(), static_cast<uint32_t>(bytes.size()) ) );
	auto* inv = dynamic_cast<RsDistantRoomInvitationItem*>(item.get());
	if(!inv || inv->mVersion < 1 || inv->mRoomId.isNull() || inv->mInviteEvent.isNull())
		return false;
	if(!DistantRoomState::verifyKey(inv->mConductorKey, inv->mConductorId)) return false;
	if(!mGixs->isOwnId(inv->mInvitee) || !ensureOwnKey(inv->mInvitee)) return false;

	return joinWith(*inv, inv->mInvitee, roomId);
}

bool p3DistantRooms::publicInvitation(const Room& room, std::string& invitation) const
{
	if(!room.state.isMember(room.ownId)) return false;

	RsDistantRoomInvitationItem inv;
	inv.mRoomId = room.state.roomId();
	inv.mName = room.state.name();
	inv.mConductorId = room.state.conductorId();
	const std::vector<uint8_t>& create = room.state.log().front().mBytes;
	inv.mInviteEvent = RsDirUtil::sha1sum(create.data(), static_cast<uint32_t>(create.size()));
	inv.mRouting = RsDistantRoomRouting::MESH;

	// Who opens the invitation links to these members, whoever is online: us,
	// the members we link to, then others heard of lately.
	inv.mContacts.push_back(room.ownId);
	std::vector<RsGxsId> others = mRouter->peers(room.state.roomId());
	const std::vector<RsGxsId> present = presentMembers(room, nowMs());
	others.insert(others.end(), present.begin(), present.end());
	for(const RsGxsId& id : others)
		if( inv.mContacts.size() < PUBLIC_CONTACTS && room.state.isMember(id)
		        && std::find(inv.mContacts.begin(), inv.mContacts.end(), id) == inv.mContacts.end() )
			inv.mContacts.push_back(id);

	std::vector<uint8_t> bytes = RsDistantRoomCodec::toBytes(&inv);
	if(bytes.empty()) return false;
	RsBase64::encode(bytes.data(), bytes.size(), invitation, true, true);
	return true;
}

bool p3DistantRooms::joinPublicRoom(
        const std::string& invitation, const RsGxsId& ownId, RsDistantRoomId& roomId )
{
	std::vector<uint8_t> bytes;
	if(RsBase64::decode(invitation, bytes) || bytes.empty()) return false;

	std::unique_ptr<RsItem> item( RsDistantRoomCodec::fromBytes(
	                                  bytes.data(), static_cast<uint32_t>(bytes.size()) ) );
	auto* inv = dynamic_cast<RsDistantRoomInvitationItem*>(item.get());
	if( !inv || inv->mVersion < 1 || inv->mRoomId.isNull() || inv->mInviteEvent.isNull()
	        || !inv->mInvitee.isNull() || inv->mRouting != RsDistantRoomRouting::MESH
	        || inv->mContacts.empty() )
		return false;
	// Made by anybody: no more tunnels than a true one asks for.
	if(inv->mContacts.size() > PUBLIC_CONTACTS) inv->mContacts.resize(PUBLIC_CONTACTS);
	if(!mGixs->isOwnId(ownId) || !ensureOwnKey(ownId)) return false;

	return joinWith(*inv, ownId, roomId);
}

bool p3DistantRooms::joinWith(
        const RsDistantRoomInvitationItem& invitation, const RsGxsId& ownId, RsDistantRoomId& roomId )
{
	RsTlvPublicRSAKey ownKey;
	if(!mGixs->getKey(ownId, ownKey)) return false;

	RS_STACK_MUTEX(mMtx);
	if(Room* old = findRoom(invitation.mRoomId))
	{
		if(!old->leftAtMs) return false;	// already in that room
		// Left, and invited again: the room starts over.
		mRouter->removeRoute(invitation.mRoomId);
		mRooms.erase(invitation.mRoomId);
	}

	std::unique_ptr<Room> room(new Room(invitation.mRoomId));
	room->name = invitation.mName;
	room->ownId = ownId;
	room->conductorId = invitation.mConductorId;
	room->conductorKey = invitation.mConductorKey;
	room->routing = invitation.mRouting;
	room->contacts = invitation.mContacts;
	// Public room: a JOIN counts if it is later than our last LEAVE.
	if(invitation.mInvitee.isNull()) room->ownCounter = nowMs();
	if(room->routing == RsDistantRoomRouting::MESH && room->contacts.empty())
		room->contacts.push_back(invitation.mConductorId);	// the owner, in a mesh room

	// JOIN follows its INVITE (public room: the creation); it takes effect
	// when the conductor sends it back with the log (mesh: when we hold the
	// event it follows).
	RsDistantRoomEventItem ev;
	ev.mKind = Kind::JOIN;
	ev.mPrev.push_back(invitation.mInviteEvent);
	ev.mRef = invitation.mInviteEvent;
	ev.mKey = ownKey;

	std::vector<uint8_t> evBytes;
	if(!makeEvent(*room, ev, evBytes)) return false;

	RsDistantRoomBlob b;
	b.mBytes = evBytes;	// mTime 0: sent when the link comes up
	room->outbox.push_back(b);

	mRouter->addRoute(routeOf(*room));
	roomId = invitation.mRoomId;
	mRooms[roomId] = std::move(room);
	stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	return true;
}

bool p3DistantRooms::sendRoomMessage(
        const RsDistantRoomId& roomId, const std::string& text, uint64_t& counter )
{
	RsGxsId own;
	if(text.empty() || !ownIdOf(roomId, own) || !ensureOwnKey(own)) return false;

	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room || !room->state.mayPost(room->ownId)) return false;

	RsDistantRoomMsgItem msg;
	msg.mRoomId = roomId;
	msg.mAuthor = room->ownId;
	msg.mCounter = room->ownCounter + 1;
	msg.mSendTime = static_cast<uint64_t>(time(nullptr));
	msg.mText = text;
	if(!sign(&msg, msg.mSignature, room->ownId)) return false;

	std::vector<uint8_t> bytes = RsDistantRoomCodec::toBytes(&msg);
	if(bytes.empty()) return false;

	const uint64_t now = nowMs();
	room->ownCounter = msg.mCounter;
	room->state.markSeen(msg.mAuthor, msg.mCounter);
	storeMessage(*room, msg, bytes, now);

	if(room->isConductor || isMesh(*room))
		forwardMessage(*room, msg.mAuthor, bytes);	// mesh: the HELLOs bring it to who misses it
	else
	{
		RsDistantRoomBlob b;
		b.mBytes = bytes;
		if(mRouter->sendTo(roomId, room->conductorId, bytes)) b.mTime = now;
		room->outbox.push_back(b);
	}

	counter = msg.mCounter;
	// Saved soon enough that the counters skipped at load cover those used
	// since the last save.
	stateChanged( room->ownCounter >= room->savedCounter + OWN_COUNTER_SKIP/2
	              ? RsConfigMgr::CheckPriority::SAVE_NOW : RsConfigMgr::CheckPriority::SAVE_OFTEN );
	return true;
}

bool p3DistantRooms::getRoomMessages(
        const RsDistantRoomId& roomId, rstime_t sinceRecvTimeMs,
        std::vector<RsDistantRoomMessage>& messages )
{
	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room) return false;

	messages.clear();
	std::map<RsGxsId, std::string> names;
	for(const StoredMsg& m : room->messages)
		if(m.msg.mRecvTime > sinceRecvTimeMs)
		{
			messages.push_back(m.msg);
			auto n = names.find(m.msg.mAuthor);
			if(n == names.end())
				n = names.emplace(m.msg.mAuthor, nameIn(*room, m.msg.mAuthor)).first;
			messages.back().mAuthorName = n->second;
		}
	return true;
}

bool p3DistantRooms::getRooms(std::vector<RsDistantRoomId>& roomIds)
{
	RS_STACK_MUTEX(mMtx);
	roomIds.clear();
	for(const auto& r : mRooms)
		if(!r.second->leftAtMs) roomIds.push_back(r.first);
	return true;
}

bool p3DistantRooms::getRoomInfo(const RsDistantRoomId& roomId, RsDistantRoomInfo& info)
{
	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room) return false;

	const DistantRoomState& s = room->state;
	info = RsDistantRoomInfo();
	info.mRoomId = roomId;
	info.mName = room->name;
	info.mConductorId = room->conductorId;
	info.mOwnId = room->ownId;
	info.mIsConductor = room->isConductor;
	info.mOwnRole = s.roleOf(room->ownId);
	info.mPolicy = s.policy();
	// Until the room's log has come, its rules are the defaults: the routing is the one of the invitation.
	if(!s.initialised()) info.mPolicy.mRouting = room->routing;
	const bool mesh = isMesh(*room);
	const std::vector<RsGxsId> peers = mRouter->peers(roomId);
	info.mLinks = static_cast<uint32_t>(peers.size());
	std::vector<RsGxsId> present;
	if(mesh)
	{
		present = presentMembers(*room, nowMs());
		info.mPresent = static_cast<uint32_t>(present.size());
	}
	info.mConductorReachable = room->isConductor
	        || (mesh ? !peers.empty() : mRouter->reachable(roomId, room->conductorId));
	info.mRemoved = removed(*room);
	info.mClosed = s.closed();
	info.mEventCount = static_cast<uint32_t>(s.log().size());
	info.mMessageCount = static_cast<uint32_t>(room->messages.size());

	const bool seeList = room->isConductor || s.canSeeMembers(info.mOwnRole);
	for(const auto& m : s.members())
	{
		if(m.second.role == Role::NONE) continue;
		++info.mMemberCount;
		if(!seeList) continue;

		RsDistantRoomMember dm;
		dm.mId = m.first;
		dm.mRole = m.second.role;
		dm.mReachable = (room->isConductor || mesh)
		        && (m.first == room->ownId || mRouter->reachable(roomId, m.first));
		dm.mOnline = mesh ? m.first == room->ownId || std::binary_search(present.begin(), present.end(), m.first)
		                  : dm.mReachable;
		dm.mName = nameIn(*room, m.first);
		info.mMembers.push_back(dm);
	}
	return true;
}

bool p3DistantRooms::setRoomPolicy(const RsDistantRoomId& roomId, const RsDistantRoomPolicy& policy)
{
	RsGxsId own;
	if(!ownIdOf(roomId, own) || !ensureOwnKey(own)) return false;

	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room) return false;

	RsDistantRoomEventItem ev;
	ev.mKind = Kind::SETTINGS;
	ev.mPolicy = policy;
	return submitOwnEvent(*room, ev);
}

bool p3DistantRooms::setMemberRole(
        const RsDistantRoomId& roomId, const RsGxsId& memberId, RsDistantRoomRole role )
{
	RsGxsId own;
	if(!ownIdOf(roomId, own) || !ensureOwnKey(own)) return false;

	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room) return false;

	RsDistantRoomEventItem ev;
	ev.mKind = Kind::ROLE;
	ev.mTarget = memberId;
	ev.mRole = role;
	return submitOwnEvent(*room, ev);
}

bool p3DistantRooms::expelMember(const RsDistantRoomId& roomId, const RsGxsId& memberId)
{
	RsGxsId own;
	if(!ownIdOf(roomId, own) || !ensureOwnKey(own)) return false;

	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room) return false;

	RsDistantRoomEventItem ev;
	ev.mKind = Kind::EXPEL;
	ev.mTarget = memberId;
	return submitOwnEvent(*room, ev);
}

bool p3DistantRooms::leaveRoom(const RsDistantRoomId& roomId)
{
	RsGxsId own;
	if(!ownIdOf(roomId, own)) return false;
	const bool haveKey = ensureOwnKey(own);

	RsGxsId roomIdentity;
	{
		RS_STACK_MUTEX(mMtx);
		Room* room = openRoom(roomId);
		if(!room) return false;

		// A member says it leaves, and keeps the room, hidden, linked as
		// before, until another node holds its LEAVE (see periodic()). The
		// owner closes the room, and keeps it, hidden, to hand the CLOSE to
		// the members who come back. A room closed, we are not in yet or were
		// expelled from just goes.
		const Role role = room->state.roleOf(room->ownId);
		const bool closed = room->state.closed();
		RsDistantRoomEventItem ev;
		ev.mKind = role == Role::OWNER ? Kind::CLOSE : Kind::LEAVE;
		std::vector<uint8_t> bytes;
		if(role == Role::OWNER && !closed && haveKey && submitOwnEvent(*room, ev))
			room->leftAtMs = nowMs();
		else if( !room->isConductor && !removed(*room) && !closed && role != Role::NONE
		         && role != Role::OWNER && haveKey && makeEvent(*room, ev, bytes) )
		{
			const uint64_t now = nowMs();
			RsDistantRoomBlob b;
			b.mBytes = bytes;
			if(isMesh(*room))
			{
				for(const RsGxsId& p : mRouter->peers(roomId))
					if(meshPeer(*room, p) && mRouter->sendTo(roomId, p, bytes)) b.mTime = now;
			}
			else if(mRouter->sendTo(roomId, room->conductorId, bytes)) b.mTime = now;
			room->outbox.push_back(b);
			room->leftAtMs = now;
		}
		else
		{
			if(room->isConductor) roomIdentity = room->conductorId;	// the room ends with its conductor
			mRouter->removeRoute(roomId);
			mRooms.erase(roomId);
		}
		stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	}

	flushWork();
	if(!roomIdentity.isNull()) mIdentity->deleteIdentity(roomIdentity);
	return true;
}

bool p3DistantRooms::eraseRoomHistory(const RsDistantRoomId& roomId)
{
	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room) return false;

	// Erased messages stay known as seen, so that a copy coming back is a duplicate.
	for(const StoredMsg& m : room->messages)
		room->state.forgetUpTo(m.msg.mAuthor, m.msg.mCounter);
	room->messages.clear();
	stateChanged(RsConfigMgr::CheckPriority::SAVE_NOW);
	return true;
}

bool p3DistantRooms::getRoomStats(RsDistantRoomStats& stats)
{
	RS_STACK_MUTEX(mMtx);
	stats = mStats;
	stats.mLinksUp = mRouter->linksUp();
	stats.mLinksWanted = mRouter->linksWanted();
	for(const auto& r : mRooms)
		if(r.second->leftAtMs && !r.second->state.closed()) ++stats.mRoomsLeaving;
	return true;
}

bool p3DistantRooms::getRoomsRevision(uint64_t& revision)
{
	revision = mRevision;
	return true;
}

void p3DistantRooms::stateChanged(RsConfigMgr::CheckPriority priority)
{
	++mRevision;
	IndicateConfigChanged(priority);
}

bool p3DistantRooms::injectRoomItem(
        const RsDistantRoomId& roomId, const RsGxsId& fromId, const std::string& itemBase64 )
{
	std::vector<uint8_t> bytes;
	if(RsBase64::decode(itemBase64, bytes) || bytes.empty()) return false;

	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room) return false;

	receiveForRoom(*room, fromId, bytes);
	return true;
}

bool p3DistantRooms::getLastRoomItem(const RsDistantRoomId& roomId, std::string& itemBase64)
{
	RS_STACK_MUTEX(mMtx);
	Room* room = openRoom(roomId);
	if(!room || room->messages.empty()) return false;

	const std::vector<uint8_t>& b = room->messages.back().blob.mBytes;
	RsBase64::encode(b.data(), b.size(), itemBase64, true, true);
	return true;
}

bool p3DistantRooms::setRoomTimeScale(uint32_t factor)
{
	if(!factor) return false;
	RS_STACK_MUTEX(mMtx);
	mTimeScale = factor;
	mRouter->setTimeScale(factor);
	return true;
}

/******************************************************************************/
/* Configuration                                                              */
/******************************************************************************/

RsSerialiser* p3DistantRooms::setupSerialiser()
{
	RsSerialiser* rss = new RsSerialiser;
	rss->addSerialType(new RsDistantRoomSerialiser);
	return rss;
}

bool p3DistantRooms::saveList(bool& cleanup, std::list<RsItem*>& items)
{
	cleanup = true;
	RS_STACK_MUTEX(mMtx);

	for(auto& r : mRooms)
	{
		Room& room = *r.second;
		auto* c = new RsDistantRoomConfigItem;
		c->mRoomId = r.first;
		c->mName = room.name;
		c->mIsConductor = room.isConductor;
		c->mOwnId = room.ownId;
		c->mConductorId = room.conductorId;
		c->mConductorKey = room.conductorKey;
		c->mOwnCounter = room.ownCounter;
		room.savedCounter = room.ownCounter;
		c->mEvents = room.state.log();
		// mHistorySecs 0: members keep the history in memory only.
		if(room.isConductor || room.state.policy().mHistorySecs)
			for(const StoredMsg& m : room.messages) c->mMessages.push_back(m.blob);
		c->mOutbox = room.outbox;
		c->mFloors = room.state.floors();
		c->mRouting = room.routing;
		c->mContacts = room.contacts;
		c->mLeftAtMs = room.leftAtMs;
		items.push_back(c);
	}
	return true;
}

bool p3DistantRooms::loadList(std::list<RsItem*>& items)
{
	RS_STACK_MUTEX(mMtx);

	for(RsItem* it : items)
	{
		auto* c = dynamic_cast<RsDistantRoomConfigItem*>(it);
		if(c && !c->mRoomId.isNull() && !mRooms.count(c->mRoomId))
		{
			std::unique_ptr<Room> room(new Room(c->mRoomId));
			room->isConductor = c->mIsConductor;
			room->name = c->mName;
			room->ownId = c->mOwnId;
			room->conductorId = c->mConductorId;
			room->conductorKey = c->mConductorKey;
			// The counters used since the last save were lost if the node
			// crashed: the next ones start past them. A save takes up to 2 s
			// even when asked at once, and a node may crash again before it:
			// the counter starts at the clock too, in milliseconds, which no
			// node posting fewer than 1000 messages a second can have reached.
			room->savedCounter = c->mOwnCounter;
			room->ownCounter = std::max(c->mOwnCounter + OWN_COUNTER_SKIP, nowMs());
			room->outbox = c->mOutbox;
			room->routing = c->mRouting;
			room->contacts = c->mContacts;
			room->leftAtMs = c->mLeftAtMs;

			// The state is computed again from the log, with every check.
			for(const RsDistantRoomBlob& b : c->mEvents)
			{
				std::unique_ptr<RsItem> i( RsDistantRoomCodec::fromBytes(
				                               b.mBytes.data(), static_cast<uint32_t>(b.mBytes.size()) ) );
				auto* ev = dynamic_cast<RsDistantRoomEventItem*>(i.get());
				if(!ev || room->state.applyEvent(*ev, b.mBytes, b.mTime) != Verdict::OK)
				{
					RsErr() << __PRETTY_FUNCTION__ << " room " << c->mRoomId
					        << ": the saved log does not check from event "
					        << room->state.log().size() << " on." << std::endl;
					break;
				}
			}

			for(const auto& f : c->mFloors) room->state.forgetUpTo(f.first, f.second);

			for(const RsDistantRoomBlob& b : c->mMessages)
			{
				std::unique_ptr<RsItem> i( RsDistantRoomCodec::fromBytes(
				                               b.mBytes.data(), static_cast<uint32_t>(b.mBytes.size()) ) );
				auto* msg = dynamic_cast<RsDistantRoomMsgItem*>(i.get());
				if(!msg) continue;
				room->state.markSeen(msg->mAuthor, msg->mCounter);
				storeMessage(*room, *msg, b.mBytes, b.mTime);
			}

			if(linked(*room, nowMs())) mRouter->addRoute(routeOf(*room));
			mRooms[c->mRoomId] = std::move(room);
		}
		delete it;
	}
	items.clear();
	return true;
}
