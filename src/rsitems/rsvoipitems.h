/*******************************************************************************
 * libretroshare/src/rsitems: rsvoipitems.h                                    *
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

#include "rsitems/rsitem.h"
#include "rsitems/rsserviceids.h"
#include "rsitems/itempriorities.h"
#include "serialiser/rsserializer.h"

// Service id, subtypes and layouts are those of the VOIP plugin, so that both
// talk to each other.

const uint8_t RS_PKT_SUBTYPE_VOIP_PING      = 0x01;
const uint8_t RS_PKT_SUBTYPE_VOIP_PONG      = 0x02;
const uint8_t RS_PKT_SUBTYPE_VOIP_PROTOCOL  = 0x03;
// 0x04 and 0x05 are unused since a change in the protocol
const uint8_t RS_PKT_SUBTYPE_VOIP_BANDWIDTH = 0x06; // never sent
const uint8_t RS_PKT_SUBTYPE_VOIP_DATA      = 0x07;

class RsVoipItem: public RsItem
{
public:
	explicit RsVoipItem(uint8_t voipSubtype) :
	    RsItem( RS_PKT_VERSION_SERVICE, RsServiceType::VOIP, voipSubtype,
	            QOS_PRIORITY_RS_VOIP ) {}

	~RsVoipItem() override = default;
	void clear() override {}
};

class RsVoipPingItem: public RsVoipItem
{
public:
	RsVoipPingItem() : RsVoipItem(RS_PKT_SUBTYPE_VOIP_PING), mSeqNo(0), mPingTS(0) {}

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	uint32_t mSeqNo;
	uint64_t mPingTS;
};

class RsVoipPongItem: public RsVoipItem
{
public:
	RsVoipPongItem() :
	    RsVoipItem(RS_PKT_SUBTYPE_VOIP_PONG), mSeqNo(0), mPingTS(0), mPongTS(0) {}

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	uint32_t mSeqNo;
	uint64_t mPingTS;
	uint64_t mPongTS;
};

class RsVoipDataItem: public RsVoipItem
{
public:
	RsVoipDataItem() : RsVoipItem(RS_PKT_SUBTYPE_VOIP_DATA), flags(0) {}
	~RsVoipDataItem() override { free(voip_data); voip_data = nullptr; }

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	uint32_t flags; /// RS_VOIP_FLAGS_AUDIO_DATA or RS_VOIP_FLAGS_VIDEO_DATA
	uint32_t data_size = 0;
	void* voip_data = nullptr;
};

class RsVoipProtocolItem: public RsVoipItem
{
public:
	RsVoipProtocolItem() :
	    RsVoipItem(RS_PKT_SUBTYPE_VOIP_PROTOCOL), protocol(0), flags(0) {}

	/** VoipProtocol_Capabilities: flags = RS_VOIP_CAPS_* of the sender, sent
	 * after each Ring and Ackn. Older peers log it as unknown and ignore it. */
	typedef enum { VoipProtocol_Ring = 1, VoipProtocol_Ackn = 2,
	               VoipProtocol_Close = 3, VoipProtocol_Bandwidth = 4,
	               VoipProtocol_Capabilities = 5 } en_Protocol;

	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override;

	uint32_t protocol;
	uint32_t flags;
};

class RsVoipSerialiser: public RsServiceSerializer
{
public:
	RsVoipSerialiser() :
	    RsServiceSerializer(static_cast<uint16_t>(RsServiceType::VOIP)) {}

	RsItem* create_item(uint16_t service, uint8_t itemSubtype) const override;
};
