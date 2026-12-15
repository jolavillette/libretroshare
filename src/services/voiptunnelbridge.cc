/*******************************************************************************
 * libretroshare/src/services: voiptunnelbridge.cc                             *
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

#include <cstdlib>
#include <cstring>

#include "services/voiptunnelbridge.h"
#include "services/p3voip.h"
#include "serialiser/rsserial.h"
#include "util/rsdebug.h"

/****
 * #define DEBUG_VOIP_TUNNEL 1
 ****/

// GXS tunnel client service id of VOIP (distant chat uses 0xa0001).
static const uint32_t VOIP_GXS_TUNNEL_SERVICE_ID = 0xa0002;

VoipTunnelBridge::VoipTunnelBridge(p3Voip& voip, RsChats& chats) :
    mVoip(voip), mChats(chats), mGxsTunnels(nullptr),
    mMutex("VoipTunnelBridge") {}

void VoipTunnelBridge::connectToGxsTunnelService(RsGxsTunnelService* tunnelService)
{
	if(mGxsTunnels || !tunnelService) return;

	mGxsTunnels = tunnelService;
	mGxsTunnels->registerClientService(VOIP_GXS_TUNNEL_SERVICE_ID, this);
}

RsPeerId VoipTunnelBridge::getOrCreateTunnelForChat(const ChatId& chatId)
{
	if(!chatId.isDistantChatId() || !mGxsTunnels) return RsPeerId();

	DistantChatPeerInfo info;
	if(!mChats.getDistantChatStatus(chatId.toDistantChatId(), info))
	{
		RsWarn() << "VOIP: no distant chat " << chatId.toStdString();
		return RsPeerId();
	}

	// 1. Do we already track a tunnel for this destination?
	RsGxsTunnelId tunnelId;
	bool haveTunnel = false;
	{
		RS_STACK_MUTEX(mMutex);
		auto it = mTunnelByDest.find(info.to_id);
		if(it != mTunnelByDest.end()) { tunnelId = it->second; haveTunnel = true; }
	}

	// 2. If not, ask for a secured tunnel. The gxs tunnel id is derived only from
	//    the (from, to) GXS id pair, not from the service id: when a distant chat
	//    tunnel to the same identity exists, gxstunnel returns that same id
	//    without firing CAN_TALK to us again, hence the status poll below.
	//    No bridge mutex is held across gxstunnel calls (lock order).
	if(!haveTunnel)
	{
		uint32_t errorCode = 0;
		if(!mGxsTunnels->requestSecuredTunnel(
		            info.to_id, info.own_id, tunnelId,
		            VOIP_GXS_TUNNEL_SERVICE_ID, errorCode ))
		{
			RsWarn() << "VOIP: requestSecuredTunnel to " << info.to_id
			         << " failed, error code " << errorCode;
			return RsPeerId();
		}
		RS_STACK_MUTEX(mMutex);
		mTunnelByDest[info.to_id] = tunnelId;
		RsDbg() << "VOIP: asked for tunnel " << tunnelId << " to " << info.to_id;
	}

	// 3. Is the tunnel usable? Either notifyTunnelStatus(CAN_TALK) came (fresh
	//    tunnel), or, for a tunnel shared with distant chat that is already up,
	//    it never comes: poll the live status.
	bool ready = false;
	{
		RS_STACK_MUTEX(mMutex);
		ready = mReadyTunnels.find(tunnelId) != mReadyTunnels.end();
	}
	if(!ready)
	{
		RsGxsTunnelService::GxsTunnelInfo gti;
		if( mGxsTunnels->getTunnelInfo(tunnelId, gti) &&
		    gti.tunnel_status == RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK )
		{
			RS_STACK_MUTEX(mMutex);
			mReadyTunnels.insert(tunnelId);
			ready = true;
		}
	}

	if(!ready) return RsPeerId(); // the caller asks again

	// 4. Ready: hand back the virtual peer id and (re)register the chat mapping.
	RS_STACK_MUTEX(mMutex);
	const RsPeerId vp(tunnelId);
	mVirtualToDistantMap[vp] = chatId.toDistantChatId();
	return vp;
}

void VoipTunnelBridge::releaseChat(const ChatId& chatId)
{
	if(!chatId.isDistantChatId() || !mGxsTunnels) return;

	// A distant chat runs on the GXS tunnel of the same id.
	const RsGxsTunnelId tid(chatId.toDistantChatId());
	const RsPeerId vp(tid);
	bool used = false;
	{
		RS_STACK_MUTEX(mMutex);

		used = mReadyTunnels.erase(tid) > 0;
		used = (mVirtualToDistantMap.erase(vp) > 0) || used;

		for(auto it = mTunnelByDest.begin(); it != mTunnelByDest.end(); )
			if(it->second == tid) { it = mTunnelByDest.erase(it); used = true; }
			else ++it;
	}

	// VOIP is listed on the tunnel once it asked for it or received data from
	// it. gxstunnel closes the tunnel, and tells the peer, when the last
	// service leaves it: left there, VOIP would keep alive a tunnel the chat
	// gave up, and the peer would never learn that the chat was closed.
	if(!used) return;

	// Off the bridge mutex, like the other gxstunnel calls in this file.
	RsGxsTunnelService::GxsTunnelInfo gti;
	if(!mGxsTunnels->getTunnelInfo(tid, gti)) return;

	RsDbg() << "VOIP: chat closed, leaving tunnel " << tid;
	mGxsTunnels->closeExistingTunnel(tid, VOIP_GXS_TUNNEL_SERVICE_ID);
}

bool VoipTunnelBridge::isVirtualPeer(const RsPeerId& id)
{
	RS_STACK_MUTEX(mMutex);
	return mReadyTunnels.find(RsGxsTunnelId(id)) != mReadyTunnels.end();
}

void VoipTunnelBridge::sendRawDataViaTunnel(
        const RsPeerId& virtualPeerId, const void* data, uint32_t size )
{
	if(!mGxsTunnels || !size || !data) return;

	// gxstunnel copies the buffer, it does not take its ownership.
	mGxsTunnels->sendData(
	            RsGxsTunnelId(virtualPeerId), VOIP_GXS_TUNNEL_SERVICE_ID,
	            static_cast<const uint8_t*>(data), size );
}

void VoipTunnelBridge::notifyTunnelStatus(
        const RsGxsTunnelId& tunnelId, uint32_t tunnelStatus )
{
	RS_STACK_MUTEX(mMutex);

	switch(tunnelStatus)
	{
	case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_CAN_TALK:
		mReadyTunnels.insert(tunnelId);
		RsDbg() << "VOIP: tunnel " << tunnelId << " can talk";
		break;

	case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_TUNNEL_DN:
	case RsGxsTunnelService::RS_GXS_TUNNEL_STATUS_REMOTELY_CLOSED:
		mReadyTunnels.erase(tunnelId);
		for(auto it = mTunnelByDest.begin(); it != mTunnelByDest.end(); )
			if(it->second == tunnelId) it = mTunnelByDest.erase(it);
			else ++it;
		RsDbg() << "VOIP: tunnel " << tunnelId << " down or closed";
		break;

	default: break;
	}
}

bool VoipTunnelBridge::acceptDataFromPeer(
        const RsGxsId& gxsId, const RsGxsTunnelId& /*tunnelId*/,
        bool /*amIClientSide*/ )
{
	// Distant calls are accepted from anyone a distant chat would accept.
#ifdef DEBUG_VOIP_TUNNEL
	RsDbg() << "VOIP: accepting tunnel data from " << gxsId;
#else
	(void) gxsId;
#endif
	return true;
}

void VoipTunnelBridge::receiveData(
        const RsGxsTunnelId& tunnelId, unsigned char* data, uint32_t dataSize )
{
	// gxstunnel gives us the ownership of 'data': free() it on every path.
	const RsPeerId virtualPeerId(tunnelId);
	const uint32_t headerSize = sizeof(DistantChatPeerId);

	if(!data || dataSize <= headerSize)
	{
		RsWarn() << "VOIP: dropping tunnel packet of " << dataSize << " bytes";
		free(data);
		return;
	}

	// 1. Peel the chat id header (the envelope p3Voip::sendItem builds).
	DistantChatPeerId incomingId;
	memcpy(&incomingId, data, headerSize);

	// The header is chosen by the remote peer. A distant chat is identified by
	// the id of the GXS tunnel it runs on (both ends derive it from the same
	// pair of identities), so the only chat a packet may claim is the one of
	// the tunnel it came through. Any other id would let a tunnel peer get its
	// call shown in another correspondent's chat window.
	if(incomingId != DistantChatPeerId(tunnelId))
	{
		RsWarn() << "VOIP: dropping packet that claims distant chat "
		         << incomingId << " on tunnel " << tunnelId;
		free(data);
		return;
	}
	registerVirtualToDistantMapping(virtualPeerId, incomingId);

	// 2. Deserialise the payload and hand it to the VOIP service.
	uint32_t remainingSize = dataSize - headerSize;
	RsItem* item = mVoip.getSerialiser()->deserialise(data + headerSize, &remainingSize);
	if(item)
	{
		item->PeerId(virtualPeerId);
		mVoip.recvItem(item);
	}
	else RsWarn() << "VOIP: undecodable packet on tunnel " << tunnelId;

	free(data);
}

void VoipTunnelBridge::registerVirtualToDistantMapping(
        const RsPeerId& virtualId, const DistantChatPeerId& chatId )
{
	RS_STACK_MUTEX(mMutex);
	mVirtualToDistantMap[virtualId] = chatId;
}

ChatId VoipTunnelBridge::resolveVirtualToDistantChat(const RsPeerId& virtualId)
{
	RS_STACK_MUTEX(mMutex);
	auto it = mVirtualToDistantMap.find(virtualId);
	return it != mVirtualToDistantMap.end() ? ChatId(it->second) : ChatId();
}
