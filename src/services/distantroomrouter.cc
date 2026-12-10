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

uint32_t DistantRoomStarRouter::linksUp() const
{
	uint32_t n = 0;
	for(const auto& l : mLinks) if(l.second.up) ++n;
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
        const RsGxsTunnelId& link, RsDistantRoomId& roomId, RsGxsId& from ) const
{
	auto l = mLinks.find(link);
	if(l == mLinks.end()) return false;

	for(const auto& r : mRoutes)
	{
		const DistantRoomRoute& route = r.second;
		if( (route.mIsConductor && route.mConductorId == l->second.own)
		        || (!route.mIsConductor && route.mOwnId == l->second.own
		            && route.mConductorId == l->second.peer) )
		{
			roomId = r.first;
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
