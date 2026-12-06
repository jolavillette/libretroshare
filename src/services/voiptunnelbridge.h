/*******************************************************************************
 * libretroshare/src/services: voiptunnelbridge.h                              *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright (C) 2026 by Retroshare Team <retroshare.project@gmail.com>        *
 *                                                                             *
 * This program is free software: you can redistribute it and/or modify        *
 * it under the terms of the GNU Affero General Public License as              *
 * published by the Free Software Foundation, either version 3 of the          *
 * License, or (at your option) any later version.                             *
 *                                                                             *
 * This program is distributed in the hope that it will be useful,             *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of              *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the                *
 * GNU Affero General Public License for more details.                         *
 *                                                                             *
 * You should have received a copy of the GNU Affero General Public License    *
 * along with this program. If not, see <https://www.gnu.org/licenses/>.       *
 *                                                                             *
 *******************************************************************************/
#pragma once

#include <map>
#include <set>

#include "retroshare/rsgxstunnel.h"
#include "retroshare/rstypes.h"
#include "retroshare/rschats.h"
#include "util/rsthreads.h"

class p3Voip;

/**
 * Transport of distant calls (GXS id to GXS id). VOIP is a client of
 * p3GxsTunnelService, which gives an end-to-end encrypted, GXS id authenticated
 * tunnel over turtle.
 *
 * A distant call peer is a virtual peer id equal to the tunnel id. Each packet
 * is the serialised VOIP item prefixed with the id of the distant chat it
 * belongs to, which must be the id of the tunnel it travels on.
 */
class VoipTunnelBridge : public RsGxsTunnelService::RsGxsTunnelClientService
{
public:
	VoipTunnelBridge(p3Voip& voip, RsChats& chats);

	/** Virtual peer id of the tunnel to the correspondent of a distant chat,
	 * asking for that tunnel when there is none. Null while the tunnel is not
	 * ready (CAN_TALK) yet: the caller asks again. */
	RsPeerId getOrCreateTunnelForChat(const ChatId& chatId);

	/** Takes VOIP off the tunnel of this distant chat, when its window closes.
	 * VOIP stays on the tunnel between calls: taking it off when a call ends
	 * could close a tunnel the far end only lists VOIP on yet. */
	void releaseChat(const ChatId& chatId);

	/// Distant chat a virtual peer belongs to, null ChatId if unknown
	ChatId resolveVirtualToDistantChat(const RsPeerId& virtualId);

	/// True if this peer id is one of our usable (CAN_TALK) tunnels
	bool isVirtualPeer(const RsPeerId& id);

	/** Pushes an already serialised VOIP packet into the tunnel. The caller
	 * keeps the ownership of 'data'. */
	void sendRawDataViaTunnel(
	        const RsPeerId& virtualPeerId, const void* data, uint32_t size );

	/* RsGxsTunnelClientService */
	void connectToGxsTunnelService(RsGxsTunnelService* tunnelService) override;
	void notifyTunnelStatus(
	        const RsGxsTunnelId& tunnelId, uint32_t tunnelStatus ) override;
	void receiveData(
	        const RsGxsTunnelId& tunnelId, unsigned char* data,
	        uint32_t dataSize ) override;
	bool acceptDataFromPeer(
	        const RsGxsId& gxsId, const RsGxsTunnelId& tunnelId,
	        bool amIClientSide ) override;

private:
	void registerVirtualToDistantMapping(
	        const RsPeerId& virtualId, const DistantChatPeerId& chatId );

	p3Voip& mVoip;
	RsChats& mChats;
	RsGxsTunnelService* mGxsTunnels;

	RsMutex mMutex;

	/// destination GXS id -> tunnel id (dedup of outgoing requests)
	std::map<RsGxsId, RsGxsTunnelId> mTunnelByDest;

	/// tunnels currently usable (CAN_TALK)
	std::set<RsGxsTunnelId> mReadyTunnels;

	/// virtual peer id (== RsPeerId(tunnel id)) -> distant chat id
	std::map<RsPeerId, DistantChatPeerId> mVirtualToDistantMap;
};
