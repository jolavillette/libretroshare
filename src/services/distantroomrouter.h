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
#include <set>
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

	/* Mesh rooms. */
	bool mMesh = false;
	uint8_t mChords = 0;	/// chords per member on top of the ring
	/// members, our identity included, sorted; before the log has come, the
	/// contacts of the invitation
	std::vector<RsGxsId> mMembers;
	/// invitees: they link to members to send their JOIN and get the log
	std::vector<RsGxsId> mGuests;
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
	virtual bool hasRoute(const RsDistantRoomId& roomId) const = 0;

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
	/// Participants of the room at the other end of a link that carries data now.
	virtual std::vector<RsGxsId> peers(const RsDistantRoomId& roomId) const = 0;
	/// Links that carry data now, all rooms together.
	virtual uint32_t linksUp() const = 0;
	/// The same links, by id: the service asks the tunnel service whether they still do.
	virtual std::vector<RsGxsTunnelId> upLinks() const = 0;

	/// Time passes: the links a room needs, to open or to close.
	virtual void tick(uint64_t nowMs) { (void)nowMs; }
	virtual void setTimeScale(uint32_t factor) { (void)factor; }

	/* Carrier side. */

	/// Links between these identities are this router's.
	virtual bool serves(const RsGxsId& own, const RsGxsId& peer) const = 0;

	/// A link exists between our identity own and the peer identity peer.
	virtual void linkKnown(const RsGxsTunnelId& link, const RsGxsId& own, const RsGxsId& peer) = 0;
	virtual bool knowsLink(const RsGxsTunnelId& link) const = 0;
	/// The link carries data; returns true if it was down.
	virtual bool linkUp(const RsGxsTunnelId& link) = 0;
	/// The link went down; returns true if it was up.
	virtual bool linkDown(const RsGxsTunnelId& link) = 0;
	/// Rooms a link may carry items of, and the identity at its other end;
	/// false if none. The room logic checks that identity in the room.
	virtual bool resolve( const RsGxsTunnelId& link,
	                      std::vector<RsDistantRoomId>& roomIds, RsGxsId& from ) const = 0;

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
	bool hasRoute(const RsDistantRoomId& roomId) const override;
	void broadcast( const RsDistantRoomId& roomId,
	                const std::vector<RsGxsId>& recipients,
	                const std::vector<uint8_t>& item,
	                uint32_t& sent, uint32_t& skipped ) override;
	bool sendTo( const RsDistantRoomId& roomId, const RsGxsId& to,
	             const std::vector<uint8_t>& item ) override;
	bool reachable(const RsDistantRoomId& roomId, const RsGxsId& id) const override;
	std::vector<RsGxsId> peers(const RsDistantRoomId& roomId) const override;
	uint32_t linksUp() const override;
	std::vector<RsGxsTunnelId> upLinks() const override;

	bool serves(const RsGxsId& own, const RsGxsId& peer) const override;
	void linkKnown(const RsGxsTunnelId& link, const RsGxsId& own, const RsGxsId& peer) override;
	bool knowsLink(const RsGxsTunnelId& link) const override;
	bool linkUp(const RsGxsTunnelId& link) override;
	bool linkDown(const RsGxsTunnelId& link) override;
	bool resolve( const RsGxsTunnelId& link,
	              std::vector<RsDistantRoomId>& roomIds, RsGxsId& from ) const override;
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

/**
 * Mesh rooms: no conductor. The members, sorted by identity, form a ring; each
 * one links to the next and to the previous one, and to the two members at each
 * of its chord offsets (drawn from the room id and a period that changes every
 * REWIRE period, the same on every member). A ring neighbour whose link goes
 * down (10 s after) or does not come up (30 s after) is skipped: the member
 * links to the next one too, and so on, so that the members online stay
 * joined when some are away. With 2 + 2 x chords links
 * or more per member, every member links to all the others.
 *
 * Both ends of a pair compute the same links. The smaller identity opens the
 * link; the other one opens it only if it is still down after a grace delay,
 * so that the two do not dig the same tunnel at once. A link nobody needs any
 * more is closed after a linger delay, by the end that opened it.
 *
 * The router does not flood: the room logic passes each new item on to the
 * members the router reaches (peers()), and compares holdings with them.
 */
class DistantRoomMeshRouter : public DistantRoomRouter
{
public:
	void addRoute(const DistantRoomRoute& route) override;
	void removeRoute(const RsDistantRoomId& roomId) override;
	bool hasRoute(const RsDistantRoomId& roomId) const override;
	void broadcast( const RsDistantRoomId& roomId,
	                const std::vector<RsGxsId>& recipients,
	                const std::vector<uint8_t>& item,
	                uint32_t& sent, uint32_t& skipped ) override;
	bool sendTo( const RsDistantRoomId& roomId, const RsGxsId& to,
	             const std::vector<uint8_t>& item ) override;
	bool reachable(const RsDistantRoomId& roomId, const RsGxsId& id) const override;
	std::vector<RsGxsId> peers(const RsDistantRoomId& roomId) const override;
	uint32_t linksUp() const override;
	std::vector<RsGxsTunnelId> upLinks() const override;
	void tick(uint64_t nowMs) override;
	void setTimeScale(uint32_t factor) override { mTimeScale = factor ? factor : 1; }

	bool serves(const RsGxsId& own, const RsGxsId& peer) const override;
	void linkKnown(const RsGxsTunnelId& link, const RsGxsId& own, const RsGxsId& peer) override;
	bool knowsLink(const RsGxsTunnelId& link) const override;
	bool linkUp(const RsGxsTunnelId& link) override;
	bool linkDown(const RsGxsTunnelId& link) override;
	bool resolve( const RsGxsTunnelId& link,
	              std::vector<RsDistantRoomId>& roomIds, RsGxsId& from ) const override;
	void takeWork( std::vector<std::pair<RsGxsId,RsGxsId> >& toOpen,
	               std::vector<RsGxsTunnelId>& toClose,
	               std::vector<DistantRoomSend>& sends ) override;

private:
	using Pair = std::pair<RsGxsId, RsGxsId>;	/// (own, peer)

	struct Link
	{
		RsGxsId own;
		RsGxsId peer;
		bool up = false;
		bool opened = false;		/// we asked for it
		bool wasUp = false;			/// carried data once
		uint64_t changedMs = 0;		/// known, up or down since
	};

	struct Room
	{
		DistantRoomRoute route;
		std::map<RsGxsId, uint64_t> wanted;	/// peer -> wanted since
	};

	const Link* linkOf(const Pair& p, RsGxsTunnelId* id = nullptr) const;
	/// up, or not given up on yet
	bool usable(const Room& room, const RsGxsId& peer) const;
	void computeWanted(Room& room);
	static bool isParticipant(const Room& room, const RsGxsId& id);
	uint64_t rewireMs() const;

	std::map<RsDistantRoomId, Room> mRooms;
	std::map<RsGxsTunnelId, Link> mLinks;
	std::map<Pair, uint64_t> mRequested;		/// asked for at
	std::map<Pair, uint64_t> mUnwantedSince;
	uint64_t mNowMs = 0;
	uint32_t mTimeScale = 1;

	std::vector<Pair> mToOpenPairs;
	std::vector<RsGxsTunnelId> mToClose;
	std::vector<DistantRoomSend> mSends;
};

/**
 * The routers of this node: each room goes to the router of its routing,
 * hosted (star) or mesh; links go to the router that serves their identities.
 */
class DistantRoomRouters : public DistantRoomRouter
{
public:
	void addRoute(const DistantRoomRoute& route) override;
	void removeRoute(const RsDistantRoomId& roomId) override;
	bool hasRoute(const RsDistantRoomId& roomId) const override;
	void broadcast( const RsDistantRoomId& roomId,
	                const std::vector<RsGxsId>& recipients,
	                const std::vector<uint8_t>& item,
	                uint32_t& sent, uint32_t& skipped ) override;
	bool sendTo( const RsDistantRoomId& roomId, const RsGxsId& to,
	             const std::vector<uint8_t>& item ) override;
	bool reachable(const RsDistantRoomId& roomId, const RsGxsId& id) const override;
	std::vector<RsGxsId> peers(const RsDistantRoomId& roomId) const override;
	uint32_t linksUp() const override;
	std::vector<RsGxsTunnelId> upLinks() const override;
	void tick(uint64_t nowMs) override;
	void setTimeScale(uint32_t factor) override;

	bool serves(const RsGxsId& own, const RsGxsId& peer) const override;
	void linkKnown(const RsGxsTunnelId& link, const RsGxsId& own, const RsGxsId& peer) override;
	bool knowsLink(const RsGxsTunnelId& link) const override;
	bool linkUp(const RsGxsTunnelId& link) override;
	bool linkDown(const RsGxsTunnelId& link) override;
	bool resolve( const RsGxsTunnelId& link,
	              std::vector<RsDistantRoomId>& roomIds, RsGxsId& from ) const override;
	void takeWork( std::vector<std::pair<RsGxsId,RsGxsId> >& toOpen,
	               std::vector<RsGxsTunnelId>& toClose,
	               std::vector<DistantRoomSend>& sends ) override;

private:
	DistantRoomRouter& of(const RsDistantRoomId& roomId);
	const DistantRoomRouter& of(const RsDistantRoomId& roomId) const;

	DistantRoomStarRouter mStar;
	DistantRoomMeshRouter mMesh;
};
