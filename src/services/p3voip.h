/*******************************************************************************
 * libretroshare/src/services: p3voip.h                                        *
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
#pragma once

#include <list>
#include <map>
#include <memory>
#include <string>

#include "retroshare/rsvoip.h"
#include "rsitems/rsvoipitems.h"
#include "services/p3service.h"
#include "pqi/p3cfgmgr.h"
#include "util/rstime.h"

class p3ServiceControl;
class RsGxsTunnelService;
class RsTlvKeyValue;
class VoipTunnelBridge;

struct VoipPeerInfo
{
	bool initialisePeerInfo(const RsPeerId& id);

	RsPeerId mId;
	double mCurrentPingTS;
	double mCurrentPingCounter;
	bool mCurrentPongRecvd;

	uint32_t mLostPongs;
	uint32_t mSentPings;
	uint32_t total_bytes_received;
	uint32_t average_incoming_bandwidth;

	std::list<RsVoipPongResult> mPongResults;
	std::list<RsVoipDataItem*> incoming_queue;
	bool mQueueOverflowLogged;
};

/**
 * Audio and video calls, with friend nodes over their direct link and with
 * the correspondent of a distant chat over a GXS tunnel (VoipTunnelBridge).
 * Same service id and items as the VOIP plugin.
 */
class p3Voip: public RsVoip, public p3FastService, public p3Config
{
public:
	p3Voip( p3ServiceControl* serviceControl,
	        RsGxsTunnelService* gxsTunnels, RsChats& chats );
	~p3Voip() override;

	/* RsVoip */
	bool sendVoipRinging(const RsPeerId& peerId, uint32_t flags) override;
	bool sendVoipAcceptCall(const RsPeerId& peerId, uint32_t flags) override;
	bool sendVoipHangUpCall(const RsPeerId& peerId, uint32_t flags) override;
	void setVoipLocalCapabilities(uint32_t caps) override;
	uint32_t getVoipPeerCapabilities(const RsPeerId& peerId) const override;
	RsPeerId getDistantCallPeer(const ChatId& chatId) override;
	ChatId getDistantCallChat(const RsPeerId& peerId) override;
	void releaseDistantChat(const ChatId& chatId) override;
	bool sendVoipData(
	        const RsPeerId& peerId, const RsVoipDataChunk& chunk ) override;
	bool getIncomingData(
	        const RsPeerId& peerId,
	        std::vector<RsVoipDataChunk>& chunks ) override;
	uint32_t getPongResults(
	        const RsPeerId& peerId, int n,
	        std::list<RsVoipPongResult>& results ) override;

	int getVoipATransmit() const override;
	void setVoipATransmit(int) override;
	int getVoipVoiceHold() const override;
	void setVoipVoiceHold(int) override;
	int getVoipfVADmin() const override;
	void setVoipfVADmin(int) override;
	int getVoipfVADmax() const override;
	void setVoipfVADmax(int) override;
	int getVoipiNoiseSuppress() const override;
	void setVoipiNoiseSuppress(int) override;
	int getVoipiMinLoudness() const override;
	void setVoipiMinLoudness(int) override;
	bool getVoipEchoCancel() const override;
	void setVoipEchoCancel(bool) override;
	std::string getVoipAudioInputDevice() const override;
	void setVoipAudioInputDevice(const std::string&) override;
	std::string getVoipAudioOutputDevice() const override;
	void setVoipAudioOutputDevice(const std::string&) override;
	std::string getVoipVideoInputDevice() const override;
	void setVoipVideoInputDevice(const std::string&) override;
	int getVoipVideoMaxBandwidth() const override;
	void setVoipVideoMaxBandwidth(int) override;
	int getVoipVideoWideMode() const override;
	void setVoipVideoWideMode(int) override;

	/* p3FastService */
	RsServiceInfo getServiceInfo() override;
	int tick() override;
	bool recvItem(RsItem* item) override;

	/* p3Config */
	RsSerialiser* setupSerialiser() override;
	bool saveList(bool& cleanup, std::list<RsItem*>&) override;
	bool loadList(std::list<RsItem*>& load) override;

	/** Serialiser of the VOIP items, used by the tunnel bridge to decode what
	 * comes out of a tunnel. */
	RsSerialiser* getSerialiser() const { return rsSerialiser; }

protected:
	/** Sends an item to a friend node, or into the GXS tunnel when its peer
	 * id is a distant call peer. Takes the ownership of the item. */
	int sendItem(RsItem* item);

private:
	void sendPackets();
	void sendPingMeasurements();
	void sendBandwidthInfo();

	bool sendVoipBandwidth(const RsPeerId& peerId, uint32_t bytesPerSec);
	void sendVoipCapabilities(const RsPeerId& peerId);

	void handlePing(RsVoipPingItem* item);
	void handlePong(RsVoipPongItem* item);
	void handleProtocol(RsVoipProtocolItem* item);
	void handleData(RsVoipDataItem* item);

	void storePingAttempt(const RsPeerId& id, double ts, uint32_t seqNo);
	void storePongResult(
	        const RsPeerId& id, uint32_t counter, double ts, double rtt,
	        double offset );

	void postVoipEvent(
	        RsVoipEventCode code, const RsPeerId& peerId, uint32_t flags );

	VoipPeerInfo* locked_GetPeerInfo(const RsPeerId& id);

	static RsTlvKeyValue push_int_value(const std::string& key, int value);
	static int pop_int_value(const std::string& s);

	mutable RsMutex mVoipMtx;

	p3ServiceControl* mServiceControl;
	std::unique_ptr<VoipTunnelBridge> mBridge;

	uint32_t mLocalCapabilities;                      /// RS_VOIP_CAPS_* we send
	std::map<RsPeerId, uint32_t> mPeerCapabilities;   /// RS_VOIP_CAPS_* received

	std::map<RsPeerId, VoipPeerInfo> mPeerInfo;
	rstime_t mSentPingTime;
	rstime_t mSentBandwidthInfoTime;
	uint32_t mCounter;

	/* Settings */
	int mATransmit;
	int mVoiceHold;
	int mVADmin;
	int mVADmax;
	int mMinLoudness;
	int mNoiseSuppress;
	bool mEchoCancel;
	std::string mAudioInputDevice;
	std::string mAudioOutputDevice;
	std::string mVideoInputDevice;
	int mVideoMaxBandwidth;
	int mVideoWideMode;
};
