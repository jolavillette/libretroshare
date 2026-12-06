/*******************************************************************************
 * libretroshare/src/rsitems: rsvoipitems.cc                                   *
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

#include "rsitems/rsvoipitems.h"
#include "serialiser/rstypeserializer.h"

RsItem* RsVoipSerialiser::create_item(uint16_t service, uint8_t itemSubtype) const
{
	if(service != static_cast<uint16_t>(RsServiceType::VOIP)) return nullptr;

	switch(itemSubtype)
	{
	case RS_PKT_SUBTYPE_VOIP_PING:     return new RsVoipPingItem();
	case RS_PKT_SUBTYPE_VOIP_PONG:     return new RsVoipPongItem();
	case RS_PKT_SUBTYPE_VOIP_PROTOCOL: return new RsVoipProtocolItem();
	case RS_PKT_SUBTYPE_VOIP_DATA:     return new RsVoipDataItem();
	default: return nullptr;
	}
}

void RsVoipProtocolItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RsTypeSerializer::serial_process<uint32_t>(j, ctx, protocol, "protocol");
	RsTypeSerializer::serial_process<uint32_t>(j, ctx, flags, "flags");
}

void RsVoipPingItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RsTypeSerializer::serial_process<uint32_t>(j, ctx, mSeqNo, "mSeqNo");
	RsTypeSerializer::serial_process<uint64_t>(j, ctx, mPingTS, "mPingTS");
}

void RsVoipPongItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RsTypeSerializer::serial_process<uint32_t>(j, ctx, mSeqNo, "mSeqNo");
	RsTypeSerializer::serial_process<uint64_t>(j, ctx, mPingTS, "mPingTS");
	RsTypeSerializer::serial_process<uint64_t>(j, ctx, mPongTS, "mPongTS");
}

void RsVoipDataItem::serial_process(
        RsGenericSerializer::SerializeJob j,
        RsGenericSerializer::SerializeContext& ctx )
{
	RsTypeSerializer::serial_process<uint32_t>(j, ctx, flags, "flags");

	RsTypeSerializer::TlvMemBlock_proxy prox(
	            reinterpret_cast<uint8_t*&>(voip_data), data_size );
	RsTypeSerializer::serial_process(j, ctx, prox, "data");
}
