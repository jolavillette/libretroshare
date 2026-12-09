/*******************************************************************************
 * libretroshare/src/retroshare: rsvoip.h                                      *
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

#include <cstdint>
#include <cstdlib>
#include <list>
#include <string>
#include <vector>

#include "retroshare/rstypes.h"
#include "retroshare/rsevents.h"
#include "retroshare/rschats.h"
#include "serialiser/rsserializable.h"
#include "serialiser/rstypeserializer.h"

class RsVoip;

/**
 * Pointer to global instance of RsVoip service implementation
 * @jsonapi{development}
 *
 * Built only with the RS_VOIP option, null otherwise.
 */
extern RsVoip* rsVoip;

/// Media of a call, in the flags of ring, accept and hang-up, and of each data
/// chunk. A call carries one of them.
static constexpr uint32_t RS_VOIP_FLAGS_VIDEO_DATA = 0x0001;
static constexpr uint32_t RS_VOIP_FLAGS_AUDIO_DATA = 0x0002;

/// Capabilities a peer advertises after each ring and accept.
static constexpr uint32_t RS_VOIP_CAPS_H264_VIDEO  = 0x0001; /// decodes H.264 video

struct RsVoipPongResult
{
	RsVoipPongResult() : mTS(0), mRTT(0), mOffset(0) {}
	RsVoipPongResult(double ts, double rtt, double offset) :
	    mTS(ts), mRTT(rtt), mOffset(offset) {}

	double mTS;
	double mRTT;
	double mOffset;
};

/// Encoded audio or video, as sent to or received from a peer.
struct RsVoipDataChunk
{
	enum RsVoipDataType
	{
		RS_VOIP_DATA_TYPE_UNKNOWN = 0x00,
		RS_VOIP_DATA_TYPE_AUDIO   = 0x01,
		RS_VOIP_DATA_TYPE_VIDEO   = 0x02
	};

	RsVoipDataChunk() : data(nullptr), size(0), type(RS_VOIP_DATA_TYPE_UNKNOWN) {}

	void* data;           /// allocated and released with malloc / free
	uint32_t size;
	RsVoipDataType type;

	void clear() { free(data); data = nullptr; size = 0; }
};

enum class RsVoipEventCode : uint8_t
{
	UNKNOWN                 = 0x00,

	/// The peer rings: mFlags gives the media of the call
	INVITATION_RECEIVED     = 0x01,

	/// The peer answered our call: mFlags gives the media of the call
	ACCEPT_RECEIVED         = 0x02,

	/// The peer hung up, declined or cancelled: mFlags gives the media
	HANGUP_RECEIVED         = 0x03,

	/// The peer measured the video it receives from us: mFlags in bytes/s
	BANDWIDTH_INFO_RECEIVED = 0x04,

	/** Media arrived from the peer while none was waiting: read it all with
	 * RsVoip::getIncomingData(). No further event comes for that peer until
	 * its queue has been read. */
	DATA_RECEIVED           = 0x05
};

struct RsVoipEvent : RsEvent
{
	RsVoipEvent() : RsEvent(RsEventType::VOIP),
	    mVoipEventCode(RsVoipEventCode::UNKNOWN), mFlags(0) {}
	~RsVoipEvent() override = default;

	RsVoipEventCode mVoipEventCode;

	/// Friend node, or the virtual peer of a distant call
	RsPeerId mPeerId;

	uint32_t mFlags;

	/// @see RsEvent
	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override
	{
		RsEvent::serial_process(j, ctx);
		RS_SERIAL_PROCESS(mVoipEventCode);
		RS_SERIAL_PROCESS(mPeerId);
		RS_SERIAL_PROCESS(mFlags);
	}
};

/**
 * Audio and video calls with a friend node, or with the correspondent of a
 * distant chat through a GXS tunnel.
 *
 * Call signalling (ring, accept, hang-up, capabilities) is exposed through the
 * JSON API, the media path (sendVoipData, getIncomingData) is not: encoded
 * frames are exchanged by native code every few milliseconds.
 * Incoming calls and media are announced by RsVoipEvent.
 *
 * A peer id is either a friend node or, for a distant chat, the virtual peer
 * returned by getDistantCallPeer().
 */
class RsVoip
{
public:
	virtual ~RsVoip() = default;

	/**
	 * @brief Ring a peer to start a call
	 * @jsonapi{development}
	 * @param[in] peerId friend node or virtual peer of a distant chat
	 * @param[in] flags RS_VOIP_FLAGS_AUDIO_DATA or RS_VOIP_FLAGS_VIDEO_DATA
	 * @return false if the request could not be sent
	 */
	virtual bool sendVoipRinging(const RsPeerId& peerId, uint32_t flags) = 0;

	/**
	 * @brief Answer the call of a peer
	 * @jsonapi{development}
	 * @param[in] peerId friend node or virtual peer of a distant chat
	 * @param[in] flags RS_VOIP_FLAGS_AUDIO_DATA or RS_VOIP_FLAGS_VIDEO_DATA
	 * @return false if the answer could not be sent
	 */
	virtual bool sendVoipAcceptCall(const RsPeerId& peerId, uint32_t flags) = 0;

	/**
	 * @brief Hang up, decline a ringing call, or cancel our own ringing
	 * @jsonapi{development}
	 * @param[in] peerId friend node or virtual peer of a distant chat
	 * @param[in] flags RS_VOIP_FLAGS_AUDIO_DATA or RS_VOIP_FLAGS_VIDEO_DATA
	 * @return false if the request could not be sent
	 */
	virtual bool sendVoipHangUpCall(const RsPeerId& peerId, uint32_t flags) = 0;

	/**
	 * @brief Set our own capabilities, sent to the peer after each ring and
	 *	accept
	 * @jsonapi{development}
	 * @param[in] caps RS_VOIP_CAPS_* flags
	 */
	virtual void setVoipLocalCapabilities(uint32_t caps) = 0;

	/**
	 * @brief Capabilities received from a peer for the current call
	 * @jsonapi{development}
	 * @param[in] peerId friend node or virtual peer of a distant chat
	 * @return RS_VOIP_CAPS_* flags, 0 if none were received (older peer, or
	 *	not received yet)
	 */
	virtual uint32_t getVoipPeerCapabilities(const RsPeerId& peerId) const = 0;

	/**
	 * @brief Peer to call the correspondent of a distant chat
	 * @jsonapi{development}
	 * Asks for a GXS tunnel to the correspondent when there is none yet.
	 * @param[in] chatId id of a distant chat
	 * @return the virtual peer to pass to the call methods, null while the
	 *	tunnel is not ready yet: ask again later
	 */
	virtual RsPeerId getDistantCallPeer(const ChatId& chatId) = 0;

	/**
	 * @brief Distant chat a virtual peer belongs to
	 * @jsonapi{development}
	 * @param[in] peerId virtual peer of a distant call
	 * @return the distant chat id, or a null ChatId if the peer is unknown
	 */
	virtual ChatId getDistantCallChat(const RsPeerId& peerId) = 0;

	/**
	 * @brief Take VOIP off the tunnel of a distant chat, when its window
	 *	closes. VOIP stays on the tunnel between calls.
	 * @jsonapi{development}
	 * @param[in] chatId id of a distant chat
	 */
	virtual void releaseDistantChat(const ChatId& chatId) = 0;

	/** Send encoded media to a peer. The caller keeps the ownership of the
	 * chunk memory. */
	virtual bool sendVoipData(
	        const RsPeerId& peerId, const RsVoipDataChunk& chunk ) = 0;

	/** Take all the media received from a peer. The caller owns the memory of
	 * the chunks and frees it with free(). */
	virtual bool getIncomingData(
	        const RsPeerId& peerId, std::vector<RsVoipDataChunk>& chunks ) = 0;

	/** Round trip measurements of pings to a peer. Empty: this node no longer
	 * sends pings (it still answers those of other peers). */
	virtual uint32_t getPongResults(
	        const RsPeerId& peerId, int n,
	        std::list<RsVoipPongResult>& results ) = 0;

	typedef enum { AudioTransmitContinous = 0, AudioTransmitVAD = 1,
	               AudioTransmitPushToTalk = 2 } enumAudioTransmit;

	/* Settings, saved in voip.cfg */

	virtual int getVoipATransmit() const = 0;
	virtual void setVoipATransmit(int) = 0;
	virtual int getVoipVoiceHold() const = 0;
	virtual void setVoipVoiceHold(int) = 0;
	virtual int getVoipfVADmin() const = 0;
	virtual void setVoipfVADmin(int) = 0;
	virtual int getVoipfVADmax() const = 0;
	virtual void setVoipfVADmax(int) = 0;
	virtual int getVoipiNoiseSuppress() const = 0;
	virtual void setVoipiNoiseSuppress(int) = 0;
	virtual int getVoipiMinLoudness() const = 0;
	virtual void setVoipiMinLoudness(int) = 0;
	virtual bool getVoipEchoCancel() const = 0;
	virtual void setVoipEchoCancel(bool) = 0;

	/** Device selection, an empty string means the system default device. The
	 * strings are the ids the front end gives its devices. */
	virtual std::string getVoipAudioInputDevice() const = 0;
	virtual void setVoipAudioInputDevice(const std::string&) = 0;
	virtual std::string getVoipAudioOutputDevice() const = 0;
	virtual void setVoipAudioOutputDevice(const std::string&) = 0;
	virtual std::string getVoipVideoInputDevice() const = 0;
	virtual void setVoipVideoInputDevice(const std::string&) = 0;

	/// Maximum outgoing video bandwidth in bytes per second.
	virtual int getVoipVideoMaxBandwidth() const = 0;
	virtual void setVoipVideoMaxBandwidth(int) = 0;

	/** What to send when the camera image is wider than 4:3: crop it to 4:3,
	 * or send it whole at its own aspect ratio. Both are decoded by every
	 * version: the frame size comes from the stream. */
	typedef enum { VideoWideCropTo4by3 = 0, VideoWideNative = 1 }
	    enumVideoWideMode;
	virtual int getVoipVideoWideMode() const = 0;
	virtual void setVoipVideoWideMode(int) = 0;
};
