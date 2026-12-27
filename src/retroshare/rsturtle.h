/*******************************************************************************
 * libretroshare/src/retroshare: rsturtle.h                                    *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2009-2018 by Cyril Soler <csoler@users.sourceforge.net>           *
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

#include <inttypes.h>
#include <string>
#include <list>
#include <vector>

#include "serialiser/rstlvbinary.h"
#include "retroshare/rstypes.h"
#include "retroshare/rsgxsifacetypes.h"
#include "serialiser/rsserializable.h"

namespace RsRegularExpression { class LinearizedExpression ; }
class RsTurtleClientService ;

class RsTurtle;

/**
 * Pointer to global instance of RsTurtle service implementation
 * @jsonapi{development}
 */
extern RsTurtle* rsTurtle;

typedef uint32_t TurtleRequestId ;
typedef RsPeerId TurtleVirtualPeerId;

struct TurtleFileInfo : RsSerializable
{
	TurtleFileInfo() : size(0) {}

	uint64_t size;    /// File size
	RsFileHash hash;  /// File hash
	std::string name; /// File name

	/// @see RsSerializable::serial_process
	void serial_process( RsGenericSerializer::SerializeJob j,
						 RsGenericSerializer::SerializeContext& ctx ) override
	{
		RS_SERIAL_PROCESS(size);
		RS_SERIAL_PROCESS(hash);

		// Use String TLV serial process for retrocompatibility
		RsTypeSerializer::serial_process(
		            j, ctx, TLV_TYPE_STR_NAME, name, "name" );
	}
} RS_DEPRECATED_FOR(TurtleFileInfoV2);

struct TurtleTunnelRequestDisplayInfo : RsSerializable
{
	TurtleTunnelRequestDisplayInfo() : request_id(0), age(0), depth(0) {}

	uint32_t request_id ;     // Id of the request
	RsPeerId source_peer_id ; // Peer that relayed the request
	uint32_t age ;            // Age in seconds
	uint32_t depth ;          // Depth of the request. Might be altered.

	/// @see RsSerializable::serial_process
	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override
	{
		RS_SERIAL_PROCESS(request_id);
		RS_SERIAL_PROCESS(source_peer_id);
		RS_SERIAL_PROCESS(age);
		RS_SERIAL_PROCESS(depth);
	}
};

struct TurtleSearchRequestDisplayInfo : RsSerializable
{
	TurtleSearchRequestDisplayInfo() : request_id(0), age(0), depth(0), hits(0) {}

	uint32_t request_id ;     // Id of the request
	RsPeerId source_peer_id ; // Peer that relayed the request
	uint32_t age ;            // Age in seconds
	uint32_t depth ;          // Depth of the request. Might be altered.
	uint32_t hits ;
	std::string keywords;

	/// @see RsSerializable::serial_process
	void serial_process( RsGenericSerializer::SerializeJob j,
	                     RsGenericSerializer::SerializeContext& ctx ) override
	{
		RS_SERIAL_PROCESS(request_id);
		RS_SERIAL_PROCESS(source_peer_id);
		RS_SERIAL_PROCESS(age);
		RS_SERIAL_PROCESS(depth);
		RS_SERIAL_PROCESS(hits);
		RS_SERIAL_PROCESS(keywords);
	}
};

class TurtleTrafficStatisticsInfo : public RsSerializable
{
	public:
		TurtleTrafficStatisticsInfo()
		    : unknown_updn_Bps(0.0f), data_up_Bps(0.0f), data_dn_Bps(0.0f),
		      tr_up_Bps(0.0f), tr_dn_Bps(0.0f), total_up_Bps(0.0f), total_dn_Bps(0.0f),
		      tr_relay_budget(0.0f), tr_received(0.0f), tr_relayed_fraction(1.0f) {}

		float unknown_updn_Bps ;	// unknown data transit bitrate (in Bytes per sec.)
		float data_up_Bps ;			// upload (in Bytes per sec.)
		float data_dn_Bps ;			// download (in Bytes per sec.)
		float tr_up_Bps ;				// tunnel requests upload bitrate (in Bytes per sec.)
		float tr_dn_Bps ;				// tunnel requests dnload bitrate (in Bytes per sec.)
		float total_up_Bps ;			// turtle network management bitrate (in Bytes per sec.)
		float total_dn_Bps ;			// turtle network management bitrate (in Bytes per sec.)

		std::vector<float> forward_probabilities ;	// probability to forward a TR as a function of depth.

		float tr_relay_budget ;		// tunnel requests of other nodes that may be relayed per second: the limit per friend times the friends that get them
		float tr_received ;			// tunnel requests of other nodes that came in to be relayed, per second
		float tr_relayed_fraction ;	// share of them that is relayed, in [0,1]

		/// @see RsSerializable::serial_process
		void serial_process( RsGenericSerializer::SerializeJob j,
		                     RsGenericSerializer::SerializeContext& ctx ) override
		{
			RS_SERIAL_PROCESS(unknown_updn_Bps);
			RS_SERIAL_PROCESS(data_up_Bps);
			RS_SERIAL_PROCESS(data_dn_Bps);
			RS_SERIAL_PROCESS(tr_up_Bps);
			RS_SERIAL_PROCESS(tr_dn_Bps);
			RS_SERIAL_PROCESS(total_up_Bps);
			RS_SERIAL_PROCESS(total_dn_Bps);
			RS_SERIAL_PROCESS(forward_probabilities);
			RS_SERIAL_PROCESS(tr_relay_budget);
			RS_SERIAL_PROCESS(tr_received);
			RS_SERIAL_PROCESS(tr_relayed_fraction);
		}
};

// Interface class for turtle hopping.
//
//   This class mainly interacts with the turtle router, that is responsible
//   for routing turtle packets between peers, accepting/forwarding search
//   requests and dowloading files.
//
//   As seen from here, the interface is really simple.
//
class RsTurtle
{
public:
		RsTurtle() {}
		virtual ~RsTurtle() {}

		// This is saved permanently.
		virtual void setEnabled(bool) = 0 ;
		virtual bool enabled() const = 0 ;

		/** Lauches a search request through the pipes, and immediately returns
		 * the request id, which will be further used by client services to
		 * handle results as they come back. */
		virtual TurtleRequestId turtleSearch(
		        unsigned char *search_bin_data, uint32_t search_bin_data_len,
		        RsTurtleClientService* client_service ) = 0;

		// Initiates tunnel handling for the given file hash.  tunnels.  Launches
		// an exception if an error occurs during the initialization process. The
		// turtle router itself does not initiate downloads, it only maintains
		// tunnels for the given hash. The download should be driven by the file
        // transfer module by calling ftServer::FileRequest().
        // Aggressive mode causes the turtle router to regularly re-ask tunnels in addition to the ones already
        // available without replacing them. In non aggressive mode, we wait for all tunnels to die before asking
        // for new tunnels.
		//
        virtual void monitorTunnels(const RsFileHash& file_hash,RsTurtleClientService *client_service,bool use_aggressive_mode) = 0 ;

		// Tells the turtle router to stop handling tunnels for the given file hash. Traditionally this should
		// be called after calling ftServer::fileCancel().
		//
		virtual void stopMonitoringTunnels(const RsFileHash& file_hash) = 0 ;

		/// Adds a client tunnel service. This means that the service will be added 
		/// to the list of services that might respond to tunnel requests.
		/// Example tunnel services include:
		///
		///	p3ChatService:		tunnels correspond to private distant chatting
		///	ftServer		 : 	tunnels correspond to file data transfer
		///
		virtual void registerTunnelService(RsTurtleClientService *service) = 0;

		/**
		 * @brief Get peer name for virtual peer id
		 * @jsonapi{development}
		 * @param[in] virtual_peer_id virtual peer id
		 * @return peer name
		 */
		virtual std::string getPeerNameForVirtualPeerId(const RsPeerId& virtual_peer_id) = 0;
		
		/**
		 * @brief Get info from the turtle router
		 * @jsonapi{development}
		 * @param[out] hashes_info active hashes info
		 * @param[out] tunnels_info active tunnels info
		 * @param[out] search_reqs_info active search requests info
		 * @param[out] tunnel_reqs_info active tunnel requests info
		 */
		virtual void getInfo(std::vector<std::vector<std::string>>& hashes_info,
		                     std::vector<std::vector<std::string>>& tunnels_info,
		                     std::vector<TurtleSearchRequestDisplayInfo>& search_reqs_info,
		                     std::vector<TurtleTunnelRequestDisplayInfo>& tunnel_reqs_info) const = 0;

		/**
		 * @brief Get info about turtle traffic
		 * @jsonapi{development}
		 * @param[out] info traffic statistics info
		 */
		virtual void getTrafficStatistics(TurtleTrafficStatisticsInfo& info) const = 0;

		// Convenience function.
		virtual bool isTurtlePeer(const RsPeerId& peer_id) const = 0 ;

		/**
		 * @brief Set how many tunnel requests of other nodes are relayed to
		 * each friend per second. The requests of this node are not limited.
		 * @jsonapi{development}
		 * @param[in] max_tr_up_rate max rate per friend
		 */
		virtual void setMaxTRForwardRate(int max_tr_up_rate) = 0 ;

		/**
		 * @brief Get how many tunnel requests of other nodes are relayed to
		 * each friend per second
		 * @jsonapi{development}
		 * @return max TR forward rate per friend
		 */
        virtual int  getMaxTRForwardRate() const = 0 ;

		/**
		 * @brief Get max tunnel request forward rate limits
		 * @jsonapi{development}
		 * @param[out] low lower limit
		 * @param[out] high higher limit
		 */
        virtual void getMaxTRForwardRateLimits(int& low,int& high) const = 0 ;

		/**
		 * @brief Set whether the search requests received from friends are
		 *  passed on to the other friends. Own searches are always sent and
		 *  received requests always answered: a node that stops forwarding
		 *  them only stops relaying the other nodes' searches. Saved.
		 * @jsonapi{development}
		 * @param[in] forward false to stop relaying them
		 */
		virtual void setSearchRequestForwarding(bool forward) = 0 ;

		/**
		 * @brief Whether the search requests received from friends are passed
		 *  on to the other friends
		 * @jsonapi{development}
		 * @return true when they are, the default
		 */
		virtual bool searchRequestForwarding() const = 0 ;

		/**
		 * @brief Set whether the tunnel requests received from friends are
		 *  passed on to the other friends. Own tunnel requests are always
		 *  sent and received ones always answered: a node that stops
		 *  forwarding them only stops relaying the other nodes' tunnels, and
		 *  so carries no tunnel data for them. It overrides
		 *  setMaxTRForwardRate(). Saved.
		 * @jsonapi{development}
		 * @param[in] forward false to stop relaying them
		 */
		virtual void setTunnelRequestForwarding(bool forward) = 0 ;

		/**
		 * @brief Whether the tunnel requests received from friends are passed
		 *  on to the other friends
		 * @jsonapi{development}
		 * @return true when they are, the default
		 */
		virtual bool tunnelRequestForwarding() const = 0 ;
};
