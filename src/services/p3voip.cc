/*******************************************************************************
 * libretroshare/src/services: p3voip.cc                                       *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright (C) 2015 by Retroshare Team <retroshare.project@gmail.com>        *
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

#include <cstring>
#include <ctime>
#include <sstream>
#include <sys/time.h>

#ifdef WINDOWS_SYS
#	include <time.h>
#	include <sys/timeb.h>
#endif

#include "services/p3voip.h"
#include "services/voiptunnelbridge.h"
#include "pqi/p3servicecontrol.h"
#include "rsitems/rsconfigitems.h"
#include "serialiser/rsserial.h"
#include "util/rsdebug.h"
#include "util/rsmemory.h"
#include "util/rsstring.h"

/****
 * #define DEBUG_VOIP 1
 ****/

/*extern*/ RsVoip* rsVoip = nullptr;

#define MAX_PONG_RESULTS      150

/* Media kept for a peer until it is read: about ten seconds of audio frames.
 * Beyond, the oldest items go, so a front end that does not read the media
 * (no call window, no media support) never makes the queue grow without end. */
#define MAX_INCOMING_QUEUE    500
#define VOIP_PING_PERIOD      10
#define VOIP_BANDWIDTH_PERIOD 5

static double getCurrentTS()
{
#ifndef WINDOWS_SYS
	struct timeval cts_tmp;
	gettimeofday(&cts_tmp, nullptr);
	return cts_tmp.tv_sec + static_cast<double>(cts_tmp.tv_usec) / 1000000.0;
#else
	struct _timeb timebuf;
	_ftime(&timebuf);
	return timebuf.time + static_cast<double>(timebuf.millitm) / 1000.0;
#endif
}

static uint64_t convertTsTo64bits(double ts)
{
	uint32_t secs = static_cast<uint32_t>(ts);
	uint32_t usecs = static_cast<uint32_t>((ts - static_cast<double>(secs)) * 1000000);
	return (static_cast<uint64_t>(secs) << 32) + usecs;
}

static double convert64bitsToTs(uint64_t bits)
{
	uint32_t usecs = static_cast<uint32_t>(bits & 0xffffffff);
	uint32_t secs = static_cast<uint32_t>((bits >> 32) & 0xffffffff);
	return secs + static_cast<double>(usecs) / 1000000.0;
}

p3Voip::p3Voip( p3ServiceControl* serviceControl,
                RsGxsTunnelService* gxsTunnels, RsChats& chats ) :
    mVoipMtx("p3Voip"), mServiceControl(serviceControl),
    mBridge(new VoipTunnelBridge(*this, chats)),
    mLocalCapabilities(0), mSentPingTime(0), mSentBandwidthInfoTime(0),
    mCounter(0),
    mATransmit(0), mVoiceHold(75), mVADmin(16018), mVADmax(23661),
    mMinLoudness(4702), mNoiseSuppress(-45), mEchoCancel(true),
    mVideoMaxBandwidth(80*1024), mVideoWideMode(RsVoip::VideoWideCropTo4by3)
{
	addSerialType(new RsVoipSerialiser());
	mBridge->connectToGxsTunnelService(gxsTunnels);
}

p3Voip::~p3Voip()
{
	RS_STACK_MUTEX(mVoipMtx);
	for(auto& it: mPeerInfo)
		for(RsVoipDataItem* item: it.second.incoming_queue) delete item;
}

RsServiceInfo p3Voip::getServiceInfo()
{
	// Name and versions of the VOIP plugin: peers match services on them.
	const std::string APP_NAME = "VOIP";
	const uint16_t APP_MAJOR_VERSION = 1;
	const uint16_t APP_MINOR_VERSION = 0;
	const uint16_t MIN_MAJOR_VERSION = 1;
	const uint16_t MIN_MINOR_VERSION = 0;

	return RsServiceInfo( static_cast<uint16_t>(RsServiceType::VOIP),
	                      APP_NAME, APP_MAJOR_VERSION, APP_MINOR_VERSION,
	                      MIN_MAJOR_VERSION, MIN_MINOR_VERSION );
}

int p3Voip::tick()
{
	sendPackets();
	return 0;
}

void p3Voip::sendPackets()
{
	rstime_t now = time(nullptr);
	rstime_t pt;
	rstime_t pt2;
	{
		RS_STACK_MUTEX(mVoipMtx);
		pt = mSentPingTime;
		pt2 = mSentBandwidthInfoTime;
	}

	if(now > pt + VOIP_PING_PERIOD)
	{
		sendPingMeasurements();

		RS_STACK_MUTEX(mVoipMtx);
		mSentPingTime = now;
	}
	if(now > pt2 + VOIP_BANDWIDTH_PERIOD)
	{
		sendBandwidthInfo();

		RS_STACK_MUTEX(mVoipMtx);
		mSentBandwidthInfoTime = now;
	}
}

void p3Voip::sendBandwidthInfo()
{
	std::set<RsPeerId> onlineIds;
	mServiceControl->getPeersConnected(getServiceInfo().mServiceType, onlineIds);

	std::list<std::pair<RsPeerId, uint32_t>> toSend;
	{
		RS_STACK_MUTEX(mVoipMtx);

		for(auto& it: mPeerInfo)
		{
			it.second.average_incoming_bandwidth =
			        0.75 * it.second.average_incoming_bandwidth +
			        0.25 * it.second.total_bytes_received / VOIP_BANDWIDTH_PERIOD;
			it.second.total_bytes_received = 0;

			if( onlineIds.find(it.first) == onlineIds.end() ||
			    it.second.average_incoming_bandwidth == 0 )
				continue;

			toSend.push_back(std::make_pair(it.first, it.second.average_incoming_bandwidth));
		}
	}

	for(auto& it: toSend)
	{
#ifdef DEBUG_VOIP
		RsDbg() << "VOIP: average bandwidth for peer " << it.first << ": "
		        << it.second << " Bps";
#endif
		sendVoipBandwidth(it.first, it.second);
	}
}

bool p3Voip::sendVoipHangUpCall(const RsPeerId& peerId, uint32_t flags)
{
	RsVoipProtocolItem* item = new RsVoipProtocolItem;
	item->protocol = RsVoipProtocolItem::VoipProtocol_Close;
	item->flags = flags;
	item->PeerId(peerId);

	return sendItem(item) > 0;
}

bool p3Voip::sendVoipAcceptCall(const RsPeerId& peerId, uint32_t flags)
{
	RsVoipProtocolItem* item = new RsVoipProtocolItem;
	item->protocol = RsVoipProtocolItem::VoipProtocol_Ackn;
	item->flags = flags;
	item->PeerId(peerId);

	bool ok = sendItem(item) > 0;
	sendVoipCapabilities(peerId);
	return ok;
}

bool p3Voip::sendVoipRinging(const RsPeerId& peerId, uint32_t flags)
{
	RsVoipProtocolItem* item = new RsVoipProtocolItem;
	item->protocol = RsVoipProtocolItem::VoipProtocol_Ring;
	item->flags = flags;
	item->PeerId(peerId);

	{
		// New call: forget what the peer advertised before, it answers with
		// its capabilities after its Ackn.
		RS_STACK_MUTEX(mVoipMtx);
		mPeerCapabilities.erase(peerId);
	}
	bool ok = sendItem(item) > 0;
	sendVoipCapabilities(peerId);
	return ok;
}

void p3Voip::sendVoipCapabilities(const RsPeerId& peerId)
{
	uint32_t caps;
	{
		RS_STACK_MUTEX(mVoipMtx);
		caps = mLocalCapabilities;
	}
	if(!caps) return;

	RsVoipProtocolItem* item = new RsVoipProtocolItem;
	item->protocol = RsVoipProtocolItem::VoipProtocol_Capabilities;
	item->flags = caps;
	item->PeerId(peerId);

	sendItem(item);
}

void p3Voip::setVoipLocalCapabilities(uint32_t caps)
{
	RS_STACK_MUTEX(mVoipMtx);
	mLocalCapabilities = caps;
}

uint32_t p3Voip::getVoipPeerCapabilities(const RsPeerId& peerId) const
{
	RS_STACK_MUTEX(mVoipMtx);
	auto it = mPeerCapabilities.find(peerId);
	return it == mPeerCapabilities.end() ? 0 : it->second;
}

RsPeerId p3Voip::getDistantCallPeer(const ChatId& chatId)
{ return mBridge->getOrCreateTunnelForChat(chatId); }

ChatId p3Voip::getDistantCallChat(const RsPeerId& peerId)
{ return mBridge->resolveVirtualToDistantChat(peerId); }

void p3Voip::releaseDistantChat(const ChatId& chatId)
{ mBridge->releaseChat(chatId); }

bool p3Voip::sendVoipBandwidth(const RsPeerId& peerId, uint32_t bytesPerSec)
{
	RsVoipProtocolItem* item = new RsVoipProtocolItem;
	item->protocol = RsVoipProtocolItem::VoipProtocol_Bandwidth;
	item->flags = bytesPerSec;
	item->PeerId(peerId);

	return sendItem(item) > 0;
}

bool p3Voip::sendVoipData(const RsPeerId& peerId, const RsVoipDataChunk& chunk)
{
#ifdef DEBUG_VOIP
	RsDbg() << "VOIP: sending " << chunk.size << " bytes of voip data";
#endif

	uint32_t flags;
	if(chunk.type == RsVoipDataChunk::RS_VOIP_DATA_TYPE_AUDIO)
		flags = RS_VOIP_FLAGS_AUDIO_DATA;
	else if(chunk.type == RsVoipDataChunk::RS_VOIP_DATA_TYPE_VIDEO)
		flags = RS_VOIP_FLAGS_VIDEO_DATA;
	else
	{
		RsErr() << "VOIP: cannot send chunk of unknown data type "
		        << static_cast<int>(chunk.type);
		return false;
	}

	RsVoipDataItem* item = new RsVoipDataItem;
	item->voip_data = rs_malloc(chunk.size);
	if(!item->voip_data)
	{
		delete item;
		return false;
	}
	memcpy(item->voip_data, chunk.data, chunk.size);
	item->PeerId(peerId);
	item->data_size = chunk.size;
	item->flags = flags;

	return sendItem(item) > 0;
}

void p3Voip::sendPingMeasurements()
{
	if(!mServiceControl) return;

	/* we ping our peers: who is online? */
	std::set<RsPeerId> onlineIds;
	mServiceControl->getPeersConnected(getServiceInfo().mServiceType, onlineIds);

	double ts = getCurrentTS();
	uint32_t counter;
	{
		RS_STACK_MUTEX(mVoipMtx);
		counter = mCounter++;
	}

	for(const RsPeerId& peerId: onlineIds)
	{
		RsVoipPingItem* pingPkt = new RsVoipPingItem();
		pingPkt->PeerId(peerId);
		pingPkt->mSeqNo = counter;
		pingPkt->mPingTS = convertTsTo64bits(ts);

		storePingAttempt(peerId, ts, counter);
		sendItem(pingPkt);
	}
}

void p3Voip::postVoipEvent(
        RsVoipEventCode code, const RsPeerId& peerId, uint32_t flags )
{
	if(!rsEvents) return;

	auto ev = std::make_shared<RsVoipEvent>();
	ev->mVoipEventCode = code;
	ev->mPeerId = peerId;
	ev->mFlags = flags;
	rsEvents->postEvent(ev);
}

void p3Voip::handleProtocol(RsVoipProtocolItem* item)
{
	switch(item->protocol)
	{
	case RsVoipProtocolItem::VoipProtocol_Ring:
	{
		// New call: the peer's capabilities follow this item.
		{
			RS_STACK_MUTEX(mVoipMtx);
			mPeerCapabilities.erase(item->PeerId());
		}
		postVoipEvent( RsVoipEventCode::INVITATION_RECEIVED,
		               item->PeerId(), item->flags );
		break;
	}
	case RsVoipProtocolItem::VoipProtocol_Ackn:
		postVoipEvent( RsVoipEventCode::ACCEPT_RECEIVED,
		               item->PeerId(), item->flags );
		break;
	case RsVoipProtocolItem::VoipProtocol_Close:
		postVoipEvent( RsVoipEventCode::HANGUP_RECEIVED,
		               item->PeerId(), item->flags );
		break;
	case RsVoipProtocolItem::VoipProtocol_Bandwidth:
		postVoipEvent( RsVoipEventCode::BANDWIDTH_INFO_RECEIVED,
		               item->PeerId(), item->flags );
		break;
	case RsVoipProtocolItem::VoipProtocol_Capabilities:
	{
		RS_STACK_MUTEX(mVoipMtx);
		mPeerCapabilities[item->PeerId()] = item->flags;
		break;
	}
	default:
		RsWarn() << "VOIP: protocol item " << item->protocol
		         << " from " << item->PeerId() << " not handled";
		break;
	}
}

void p3Voip::handleData(RsVoipDataItem* item)
{
	const RsPeerId peerId = item->PeerId();
	bool wasEmpty;
	{
		RS_STACK_MUTEX(mVoipMtx);

		// Distant call peers (tunnels) are not known beforehand: an entry is
		// made for them on the fly.
		VoipPeerInfo* info = locked_GetPeerInfo(peerId);

		wasEmpty = info->incoming_queue.empty();
		info->incoming_queue.push_back(item);

		while(info->incoming_queue.size() > MAX_INCOMING_QUEUE)
		{
			delete info->incoming_queue.front();
			info->incoming_queue.pop_front();

			if(!info->mQueueOverflowLogged)
			{
				RsWarn() << "VOIP: media from " << peerId << " is not read, "
				         << "dropping the oldest";
				info->mQueueOverflowLogged = true;
			}
		}

		// For video data, measure the bandwidth
		if(item->flags & RS_VOIP_FLAGS_VIDEO_DATA)
			info->total_bytes_received += item->data_size;
	}

	// One event when the queue stops being empty: getIncomingData() takes the
	// whole queue, so a reader never misses data, and no event is posted per
	// frame.
	if(wasEmpty) postVoipEvent(RsVoipEventCode::DATA_RECEIVED, peerId, 0);
}

bool p3Voip::getIncomingData(
        const RsPeerId& peerId, std::vector<RsVoipDataChunk>& incomingDataChunks )
{
	incomingDataChunks.clear();

	std::list<RsVoipDataItem*> queue;
	{
		RS_STACK_MUTEX(mVoipMtx);

		auto it = mPeerInfo.find(peerId);
		if(it == mPeerInfo.end())
		{
			RsWarn() << "VOIP: no incoming data for unknown peer " << peerId;
			return false;
		}
		queue.swap(it->second.incoming_queue);
		it->second.mQueueOverflowLogged = false;
	}

	for(RsVoipDataItem* item: queue)
	{
		uint32_t typeFlags = item->flags & (RS_VOIP_FLAGS_AUDIO_DATA | RS_VOIP_FLAGS_VIDEO_DATA);
		RsVoipDataChunk chunk;

		if(typeFlags == RS_VOIP_FLAGS_AUDIO_DATA)
			chunk.type = RsVoipDataChunk::RS_VOIP_DATA_TYPE_AUDIO;
		else if(typeFlags == RS_VOIP_FLAGS_VIDEO_DATA)
			chunk.type = RsVoipDataChunk::RS_VOIP_DATA_TYPE_VIDEO;
		else
		{
			RsWarn() << "VOIP: dropping data item of unknown type " << typeFlags;
			delete item;
			continue;
		}

		// The chunk takes over the item's buffer.
		chunk.data = item->voip_data;
		chunk.size = item->data_size;
		item->voip_data = nullptr;
		item->data_size = 0;
		delete item;

		incomingDataChunks.push_back(chunk);
	}

	return true;
}

bool p3Voip::recvItem(RsItem* item)
{
	bool keep = false;

	switch(item->PacketSubType())
	{
	case RS_PKT_SUBTYPE_VOIP_PING:
		if(auto ping = dynamic_cast<RsVoipPingItem*>(item)) handlePing(ping);
		break;
	case RS_PKT_SUBTYPE_VOIP_PONG:
		if(auto pong = dynamic_cast<RsVoipPongItem*>(item)) handlePong(pong);
		break;
	case RS_PKT_SUBTYPE_VOIP_PROTOCOL:
		if(auto prot = dynamic_cast<RsVoipProtocolItem*>(item)) handleProtocol(prot);
		break;
	case RS_PKT_SUBTYPE_VOIP_DATA:
		if(auto data = dynamic_cast<RsVoipDataItem*>(item))
		{
			handleData(data);
			keep = true;
		}
		break;
	default: break;
	}

	if(!keep) delete item;
	return true;
}

void p3Voip::handlePing(RsVoipPingItem* ping)
{
	// With a ping, we just respond as quickly as possible: they do the maths.
	RsVoipPongItem* pong = new RsVoipPongItem();
	pong->PeerId(ping->PeerId());
	pong->mPingTS = ping->mPingTS;
	pong->mSeqNo = ping->mSeqNo;
	pong->mPongTS = convertTsTo64bits(getCurrentTS());

	sendItem(pong);
}

void p3Voip::handlePong(RsVoipPongItem* pong)
{
	double recvTS = getCurrentTS();
	double pingTS = convert64bitsToTs(pong->mPingTS);
	double pongTS = convert64bitsToTs(pong->mPongTS);

	double rtt = recvTS - pingTS;
	double offset = pongTS - (recvTS - rtt / 2.0); // their time = our time + offset

	storePongResult(pong->PeerId(), pong->mSeqNo, pingTS, rtt, offset);
}

void p3Voip::storePingAttempt(const RsPeerId& id, double ts, uint32_t seqNo)
{
	RS_STACK_MUTEX(mVoipMtx);
	VoipPeerInfo* peerInfo = locked_GetPeerInfo(id);

	peerInfo->mCurrentPingTS = ts;
	peerInfo->mCurrentPingCounter = seqNo;

	peerInfo->mSentPings++;
	if(!peerInfo->mCurrentPongRecvd) peerInfo->mLostPongs++;

	peerInfo->mCurrentPongRecvd = true;
}

void p3Voip::storePongResult(
        const RsPeerId& id, uint32_t counter, double ts, double rtt,
        double offset )
{
	RS_STACK_MUTEX(mVoipMtx);
	VoipPeerInfo* peerInfo = locked_GetPeerInfo(id);

	if(peerInfo->mCurrentPingCounter == counter)
		peerInfo->mCurrentPongRecvd = true;

	peerInfo->mPongResults.push_back(RsVoipPongResult(ts, rtt, offset));
	while(peerInfo->mPongResults.size() > MAX_PONG_RESULTS)
		peerInfo->mPongResults.pop_front();
}

uint32_t p3Voip::getPongResults(
        const RsPeerId& id, int n, std::list<RsVoipPongResult>& results )
{
	RS_STACK_MUTEX(mVoipMtx);
	VoipPeerInfo* peer = locked_GetPeerInfo(id);

	int i = 0;
	for( auto it = peer->mPongResults.rbegin();
	     it != peer->mPongResults.rend() && i < n; ++it, ++i )
		results.push_back(*it); // newest first
	return i;
}

VoipPeerInfo* p3Voip::locked_GetPeerInfo(const RsPeerId& id)
{
	auto it = mPeerInfo.find(id);
	if(it == mPeerInfo.end())
	{
		it = mPeerInfo.insert(std::make_pair(id, VoipPeerInfo())).first;
		it->second.initialisePeerInfo(id);
	}
	return &it->second;
}

bool VoipPeerInfo::initialisePeerInfo(const RsPeerId& id)
{
	mId = id;

	mCurrentPingTS = 0;
	mCurrentPingCounter = 0;
	mCurrentPongRecvd = true;

	mSentPings = 0;
	mLostPongs = 0;
	average_incoming_bandwidth = 0;
	total_bytes_received = 0;
	mQueueOverflowLogged = false;

	mPongResults.clear();
	return true;
}

int p3Voip::sendItem(RsItem* item)
{
	if(!mBridge->isVirtualPeer(item->PeerId()))
		return p3FastService::sendItem(item);

	// Distant call: [distant chat id][serialised item] into the GXS tunnel.
	const DistantChatPeerId rawId =
	        mBridge->resolveVirtualToDistantChat(item->PeerId()).toDistantChatId();
	const uint32_t headerSize = sizeof(DistantChatPeerId);

	uint32_t itemSize = rsSerialiser->size(item);
	if(!itemSize)
	{
		RsWarn() << "VOIP: dropping item of size zero for " << item->PeerId();
		delete item;
		return 0;
	}

	const uint32_t totalSize = headerSize + itemSize;
	uint8_t* buf = static_cast<uint8_t*>(rs_malloc(totalSize));
	if(!buf)
	{
		delete item;
		return 0;
	}

	memcpy(buf, &rawId, headerSize);
	uint32_t remainingSize = itemSize;
	bool ok = rsSerialiser->serialise(item, buf + headerSize, &remainingSize);
	if(ok) mBridge->sendRawDataViaTunnel(item->PeerId(), buf, totalSize);
	else RsErr() << "VOIP: serialisation for tunnel peer " << item->PeerId() << " failed";

	free(buf);
	delete item;
	return ok ? 1 : 0;
}

/* Settings */

#define VOIP_GETTER(type, name, member) \
	type p3Voip::name() const { RS_STACK_MUTEX(mVoipMtx); return member; }

VOIP_GETTER(int, getVoipATransmit, mATransmit)
VOIP_GETTER(int, getVoipVoiceHold, mVoiceHold)
VOIP_GETTER(int, getVoipfVADmin, mVADmin)
VOIP_GETTER(int, getVoipfVADmax, mVADmax)
VOIP_GETTER(int, getVoipiNoiseSuppress, mNoiseSuppress)
VOIP_GETTER(int, getVoipiMinLoudness, mMinLoudness)
VOIP_GETTER(bool, getVoipEchoCancel, mEchoCancel)
VOIP_GETTER(std::string, getVoipAudioInputDevice, mAudioInputDevice)
VOIP_GETTER(std::string, getVoipAudioOutputDevice, mAudioOutputDevice)
VOIP_GETTER(std::string, getVoipVideoInputDevice, mVideoInputDevice)
VOIP_GETTER(int, getVoipVideoMaxBandwidth, mVideoMaxBandwidth)
VOIP_GETTER(int, getVoipVideoWideMode, mVideoWideMode)

// IndicateConfigChanged() is called off mVoipMtx: saveList() takes it.
#define VOIP_SETTER(type, name, member) \
	void p3Voip::name(type v) \
	{ { RS_STACK_MUTEX(mVoipMtx); member = v; } IndicateConfigChanged(); }

VOIP_SETTER(int, setVoipATransmit, mATransmit)
VOIP_SETTER(int, setVoipVoiceHold, mVoiceHold)
VOIP_SETTER(int, setVoipfVADmin, mVADmin)
VOIP_SETTER(int, setVoipfVADmax, mVADmax)
VOIP_SETTER(int, setVoipiNoiseSuppress, mNoiseSuppress)
VOIP_SETTER(int, setVoipiMinLoudness, mMinLoudness)
VOIP_SETTER(bool, setVoipEchoCancel, mEchoCancel)
VOIP_SETTER(const std::string&, setVoipAudioInputDevice, mAudioInputDevice)
VOIP_SETTER(const std::string&, setVoipAudioOutputDevice, mAudioOutputDevice)
VOIP_SETTER(const std::string&, setVoipVideoInputDevice, mVideoInputDevice)
VOIP_SETTER(int, setVoipVideoMaxBandwidth, mVideoMaxBandwidth)

void p3Voip::setVoipVideoWideMode(int m)
{
	{
		RS_STACK_MUTEX(mVoipMtx);
		mVideoWideMode = (m == RsVoip::VideoWideNative) ?
		            RsVoip::VideoWideNative : RsVoip::VideoWideCropTo4by3;
	}
	IndicateConfigChanged();
}

RsTlvKeyValue p3Voip::push_int_value(const std::string& key, int value)
{
	RsTlvKeyValue kv;
	kv.key = key;
	rs_sprintf(kv.value, "%d", value);
	return kv;
}

int p3Voip::pop_int_value(const std::string& s)
{
	std::istringstream is(s);
	int val = 0;
	is >> val;
	return val;
}

// Keys of the VOIP plugin's voip.cfg, kept so that its settings carry over.
bool p3Voip::saveList(bool& cleanup, std::list<RsItem*>& lst)
{
	cleanup = true;

	RsConfigKeyValueSet* vitem = new RsConfigKeyValueSet;
	auto& pairs = vitem->tlvkvs.pairs;

	RS_STACK_MUTEX(mVoipMtx);

	pairs.push_back(push_int_value("P3VOIP_CONFIG_ATRANSMIT", mATransmit));
	pairs.push_back(push_int_value("P3VOIP_CONFIG_VOICEHOLD", mVoiceHold));
	pairs.push_back(push_int_value("P3VOIP_CONFIG_VADMIN", mVADmin));
	pairs.push_back(push_int_value("P3VOIP_CONFIG_VADMAX", mVADmax));
	pairs.push_back(push_int_value("P3VOIP_CONFIG_NOISE_SUP", mNoiseSuppress));
	pairs.push_back(push_int_value("P3VOIP_CONFIG_MIN_LOUDN", mMinLoudness));
	pairs.push_back(push_int_value("P3VOIP_CONFIG_ECHO_CNCL", mEchoCancel));
	pairs.push_back(push_int_value("P3VOIP_CONFIG_VIDEO_BW", mVideoMaxBandwidth));
	pairs.push_back(push_int_value("P3VOIP_CONFIG_VIDEO_WIDE", mVideoWideMode));

	RsTlvKeyValue kv;
	kv.key = "P3VOIP_CONFIG_AUDIO_IN";  kv.value = mAudioInputDevice;  pairs.push_back(kv);
	kv.key = "P3VOIP_CONFIG_AUDIO_OUT"; kv.value = mAudioOutputDevice; pairs.push_back(kv);
	kv.key = "P3VOIP_CONFIG_VIDEO_IN";  kv.value = mVideoInputDevice;  pairs.push_back(kv);

	lst.push_back(vitem);
	return true;
}

bool p3Voip::loadList(std::list<RsItem*>& load)
{
	RS_STACK_MUTEX(mVoipMtx);

	for(RsItem* item: load)
	{
		RsConfigKeyValueSet* vitem = dynamic_cast<RsConfigKeyValueSet*>(item);
		if(vitem)
			for(const RsTlvKeyValue& kv: vitem->tlvkvs.pairs)
			{
				if(kv.key == "P3VOIP_CONFIG_ATRANSMIT") mATransmit = pop_int_value(kv.value);
				else if(kv.key == "P3VOIP_CONFIG_VOICEHOLD") mVoiceHold = pop_int_value(kv.value);
				else if(kv.key == "P3VOIP_CONFIG_VADMIN") mVADmin = pop_int_value(kv.value);
				else if(kv.key == "P3VOIP_CONFIG_VADMAX") mVADmax = pop_int_value(kv.value);
				else if(kv.key == "P3VOIP_CONFIG_NOISE_SUP") mNoiseSuppress = pop_int_value(kv.value);
				else if(kv.key == "P3VOIP_CONFIG_MIN_LOUDN") mMinLoudness = pop_int_value(kv.value);
				else if(kv.key == "P3VOIP_CONFIG_ECHO_CNCL") mEchoCancel = pop_int_value(kv.value);
				else if(kv.key == "P3VOIP_CONFIG_VIDEO_BW") mVideoMaxBandwidth = pop_int_value(kv.value);
				else if(kv.key == "P3VOIP_CONFIG_VIDEO_WIDE")
					mVideoWideMode = (pop_int_value(kv.value) == RsVoip::VideoWideNative) ?
					            RsVoip::VideoWideNative : RsVoip::VideoWideCropTo4by3;
				else if(kv.key == "P3VOIP_CONFIG_AUDIO_IN") mAudioInputDevice = kv.value;
				else if(kv.key == "P3VOIP_CONFIG_AUDIO_OUT") mAudioOutputDevice = kv.value;
				else if(kv.key == "P3VOIP_CONFIG_VIDEO_IN") mVideoInputDevice = kv.value;
			}
		delete item;
	}

	load.clear();
	return true;
}

RsSerialiser* p3Voip::setupSerialiser()
{
	RsSerialiser* serialiser = new RsSerialiser();
	serialiser->addSerialType(new RsVoipSerialiser());
	serialiser->addSerialType(new RsGeneralConfigSerialiser());
	return serialiser;
}
