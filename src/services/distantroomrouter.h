/*******************************************************************************
 * libretroshare/src/services: distantroomrouter.h                             *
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
#include <utility>
#include <vector>

#include "retroshare/rsdistantrooms.h"
#include "retroshare/rsgxstunnel.h"

/** What the routing knows of a room this node takes part in. */
struct DistantRoomRoute
{
	RsDistantRoomId mRoomId;
	bool mIsConductor = false;
	RsGxsId mOwnId;			/// identity this node uses in the room
	RsGxsId mConductorId;	/// room identity of the conductor
};

/** A send the service performs once its mutex is released. */
struct DistantRoomSend
{
	RsGxsTunnelId mTunnel;
	std::vector<uint8_t> mBytes;
};

/**
 * Routing of the distant rooms. The room logic decides which participants must
 * get an item; the router decides how it reaches them, over links of the
 * carrier (GXS tunnels, each joining one of our identities to a peer identity).
 *
 * A decentralised room replaces the router, not the room logic.
 *
 * All calls are made under the service mutex: the router never calls the
 * tunnel service itself. It queues the links to open or close and the sends,
 * and the service performs them (takeWork()) once the mutex is released.
 */
class DistantRoomRouter
{
public:
	virtual ~DistantRoomRouter() = default;

	/// A room this node takes part in.
	virtual void addRoute(const DistantRoomRoute& route) = 0;
	/// A room this node leaves.
	virtual void removeRoute(const RsDistantRoomId& roomId) = 0;

	/**
	 * An item every participant in recipients must get.
	 * @param[out] sent copies sent now
	 * @param[out] skipped participants out of reach now: they get the item
	 *	when they catch up
	 */
	virtual void broadcast( const RsDistantRoomId& roomId,
	                        const std::vector<RsGxsId>& recipients,
	                        const std::vector<uint8_t>& item,
	                        uint32_t& sent, uint32_t& skipped ) = 0;

	/// An item for one participant; false if it is out of reach now.
	virtual bool sendTo( const RsDistantRoomId& roomId, const RsGxsId& to,
	                     const std::vector<uint8_t>& item ) = 0;

	virtual bool reachable(const RsDistantRoomId& roomId, const RsGxsId& id) const = 0;
	/// Links that carry data now, all rooms together.
	virtual uint32_t linksUp() const = 0;

	/* Carrier side. */

	/// A link exists between our identity own and the peer identity peer.
	virtual void linkKnown(const RsGxsTunnelId& link, const RsGxsId& own, const RsGxsId& peer) = 0;
	virtual bool knowsLink(const RsGxsTunnelId& link) const = 0;
	/// The link carries data; returns true if it was down.
	virtual bool linkUp(const RsGxsTunnelId& link) = 0;
	/// The link went down; returns true if it was up.
	virtual bool linkDown(const RsGxsTunnelId& link) = 0;
	/// Room and participant behind a link; false if none.
	virtual bool resolve( const RsGxsTunnelId& link,
	                      RsDistantRoomId& roomId, RsGxsId& from ) const = 0;

	/// Links to request (peer, own), links to close, and sends, queued since the last call.
	virtual void takeWork( std::vector<std::pair<RsGxsId,RsGxsId> >& toOpen,
	                       std::vector<RsGxsTunnelId>& toClose,
	                       std::vector<DistantRoomSend>& sends ) = 0;
};

/**
 * Hosted rooms (v0): each member keeps one link to the room identity of the
 * conductor; the conductor holds one link per member. A member sends every item
 * to the conductor, the conductor sends to each member.
 */
class DistantRoomStarRouter : public DistantRoomRouter
{
public:
	void addRoute(const DistantRoomRoute& route) override;
	void removeRoute(const RsDistantRoomId& roomId) override;
	void broadcast( const RsDistantRoomId& roomId,
	                const std::vector<RsGxsId>& recipients,
	                const std::vector<uint8_t>& item,
	                uint32_t& sent, uint32_t& skipped ) override;
	bool sendTo( const RsDistantRoomId& roomId, const RsGxsId& to,
	             const std::vector<uint8_t>& item ) override;
	bool reachable(const RsDistantRoomId& roomId, const RsGxsId& id) const override;
	uint32_t linksUp() const override;

	void linkKnown(const RsGxsTunnelId& link, const RsGxsId& own, const RsGxsId& peer) override;
	bool knowsLink(const RsGxsTunnelId& link) const override;
	bool linkUp(const RsGxsTunnelId& link) override;
	bool linkDown(const RsGxsTunnelId& link) override;
	bool resolve( const RsGxsTunnelId& link,
	              RsDistantRoomId& roomId, RsGxsId& from ) const override;
	void takeWork( std::vector<std::pair<RsGxsId,RsGxsId> >& toOpen,
	               std::vector<RsGxsTunnelId>& toClose,
	               std::vector<DistantRoomSend>& sends ) override;

private:
	struct Link
	{
		RsGxsId own;
		RsGxsId peer;
		bool up = false;
	};

	/// The link of ours toward a participant of a room, or a null id.
	RsGxsTunnelId linkTo(const DistantRoomRoute& route, const RsGxsId& to, bool upOnly) const;

	std::map<RsDistantRoomId, DistantRoomRoute> mRoutes;
	std::map<RsGxsTunnelId, Link> mLinks;

	std::vector<std::pair<RsGxsId,RsGxsId> > mToOpen;
	std::vector<RsGxsTunnelId> mToClose;
	std::vector<DistantRoomSend> mSends;
};
