/*******************************************************************************
 * libretroshare/src/util: rssocketcensus.cc                                   *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright (C) 2026  jolavillette                                            *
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

// Debug probe: logs every socket this process holds, with the TCP segment and
// byte counters the kernel keeps for it. On Android nothing outside the
// process may read them, so this is the only way to tell which connection
// carries the packets the system counts for the application. It also counts
// what each JSON API event stream sends, to tell which events keep the
// interface of the app busy, and logs the bandwidth totals the core gives the
// app's statistics.
//
// Off unless RS_SOCKET_CENSUS is set to anything but 0: the Android service
// sets it in a debuggable APK, a desktop node gets it on its launch line.

#include "util/rsdebug.h"
#include "retroshare/rsconfig.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <utility>

#ifdef WINDOWS_SYS
#	include <winsock2.h>
#else
#	include <netinet/in.h>
#endif

namespace
{
struct UdpCount
{
	uint32_t mPackets[2] = { 0, 0 };
	uint64_t mBytes[2] = { 0, 0 };
};
std::mutex udpCountMtx;
/// By remote address and port, both in network byte order.
std::map<std::pair<uint32_t, uint16_t>, UdpCount> udpCounts;

/// What one JSON API event stream sent to its client.
struct StreamCount
{
	int mType = 0;
	uint32_t mEvents = 0;
	uint64_t mBytes = 0;
	std::string mLast;
};
std::mutex streamCountMtx;
/// By event handler id, one per stream.
std::map<uint32_t, StreamCount> streamCounts;
}

/// Read once: the Android service sets the variable before the core starts.
static bool censusOn()
{
	static const bool on = []
	{
		const char* value = getenv("RS_SOCKET_CENSUS");
		return value && *value && strcmp(value, "0") != 0;
	}();
	return on;
}

/// For the probes placed elsewhere in the core (bandwidth statistics).
bool rsSocketCensusOn() { return censusOn(); }

void rsCountUdpPacket(bool sent, const struct sockaddr_in& remote, int size)
{
	if(!censusOn()) return;

	std::lock_guard<std::mutex> lock(udpCountMtx);
	if(udpCounts.size() > 5000) return;
	UdpCount& count(udpCounts[std::make_pair(
	                    remote.sin_addr.s_addr, remote.sin_port )]);
	++count.mPackets[sent ? 1 : 0];
	count.mBytes[sent ? 1 : 0] += size > 0 ? size : 0;
}

void rsCountJsonApiEvent(
        uint32_t stream, int streamType, const std::string& message )
{
	if(!censusOn()) return;

	std::lock_guard<std::mutex> lock(streamCountMtx);
	if(streamCounts.size() > 100 && !streamCounts.count(stream)) return;
	StreamCount& count(streamCounts[stream]);
	count.mType = streamType;
	++count.mEvents;
	count.mBytes += message.size();
	// The start of the event names its kind and code; it stops before the
	// text of a chat message.
	count.mLast = message.substr(0, 160);
}

#ifdef __linux__

#include <arpa/inet.h>
#include <dirent.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>

static std::string addressToString(const sockaddr_storage& addr)
{
	char text[INET6_ADDRSTRLEN] = "";
	std::ostringstream out;
	if(addr.ss_family == AF_INET)
	{
		const sockaddr_in& in(reinterpret_cast<const sockaddr_in&>(addr));
		inet_ntop(AF_INET, &in.sin_addr, text, sizeof(text));
		out << text << ":" << ntohs(in.sin_port);
	}
	else if(addr.ss_family == AF_INET6)
	{
		const sockaddr_in6& in6(reinterpret_cast<const sockaddr_in6&>(addr));
		inet_ntop(AF_INET6, &in6.sin6_addr, text, sizeof(text));
		out << "[" << text << "]:" << ntohs(in6.sin6_port);
	}
	else if(addr.ss_family == AF_UNIX)
		out << "unix";
	else
		out << "family " << addr.ss_family;
	return out.str();
}

/// Logs the UDP packets counted since the last call: the totals, then the
/// addresses that exchanged the most.
static void logUdpCounts()
{
	std::map<std::pair<uint32_t, uint16_t>, UdpCount> counts;
	{
		std::lock_guard<std::mutex> lock(udpCountMtx);
		counts.swap(udpCounts);
	}

	UdpCount total;
	std::multimap<uint32_t, std::string> byPackets;
	for(const auto& count: counts)
	{
		for(int i = 0; i < 2; ++i)
		{
			total.mPackets[i] += count.second.mPackets[i];
			total.mBytes[i] += count.second.mBytes[i];
		}
		char text[INET_ADDRSTRLEN] = "";
		in_addr addr;
		addr.s_addr = count.first.first;
		inet_ntop(AF_INET, &addr, text, sizeof(text));
		std::ostringstream line;
		line << text << ":" << ntohs(count.first.second)
		     << " sent " << count.second.mPackets[1] << "x"
		     << count.second.mBytes[1] << "B received "
		     << count.second.mPackets[0] << "x" << count.second.mBytes[0]
		     << "B";
		byPackets.insert(std::make_pair(
		        count.second.mPackets[0] + count.second.mPackets[1],
		        line.str() ));
	}

	RsInfo() << "Socket census: UDP since the last census, "
	         << counts.size() << " addresses: sent " << total.mPackets[1]
	         << " packets " << total.mBytes[1] << " B, received "
	         << total.mPackets[0] << " packets " << total.mBytes[0] << " B";
	int shown = 0;
	for(auto it = byPackets.rbegin(); it != byPackets.rend() && shown < 15;
	    ++it, ++shown)
		RsInfo() << "Socket census: UDP " << it->second;
}

/// Logs what rsConfig returns for the bandwidth statistics, in total and per
/// friend: the app's Statistics page showed zero totals on a phone while the
/// desktop, same core, showed them.
static void logBandwidth()
{
	if(!rsConfig)
	{
		RsInfo() << "Socket census: bandwidth: no rsConfig";
		return;
	}
	RsConfigDataRates total;
	int ret = rsConfig->getTotalBandwidthRates(total);
	std::map<RsPeerId, RsConfigDataRates> peers;
	int peersRet = rsConfig->getAllBandwidthRates(peers);
	RsInfo() << "Socket census: bandwidth total (ret " << ret << ") in "
	         << total.mTotalIn << " B out " << total.mTotalOut
	         << " B, rate in " << total.mRateIn << " out " << total.mRateOut
	         << " kB/s; " << peers.size() << " friends (ret " << peersRet << ")";
	for(const auto& peer: peers)
		RsInfo() << "Socket census: bandwidth friend " << peer.first
		         << " in " << peer.second.mTotalIn << " B out "
		         << peer.second.mTotalOut << " B, rate in "
		         << peer.second.mRateIn << " out " << peer.second.mRateOut
		         << " kB/s";
}

/// Logs what each JSON API event stream sent since the last call.
static void logJsonApiEvents()
{
	std::map<uint32_t, StreamCount> counts;
	{
		std::lock_guard<std::mutex> lock(streamCountMtx);
		counts.swap(streamCounts);
	}

	RsInfo() << "Socket census: JSON API events since the last census, "
	         << counts.size() << " streams";
	for(const auto& count: counts)
		RsInfo() << "Socket census: events stream " << count.first
		         << " type " << count.second.mType << ": "
		         << count.second.mEvents << " events "
		         << count.second.mBytes << " B, last " << count.second.mLast;
}

void rsLogSocketCensus()
{
	if(!censusOn()) return;

	logUdpCounts();
	logJsonApiEvents();
	logBandwidth();

	DIR* dir = opendir("/proc/self/fd");
	if(!dir) return;

	while(dirent* entry = readdir(dir))
	{
		char* end = nullptr;
		int fd = static_cast<int>(strtol(entry->d_name, &end, 10));
		if(end == entry->d_name || *end) continue;

		int type = 0;
		socklen_t length = sizeof(type);
		if(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length)) continue;

		sockaddr_storage local, peer;
		memset(&local, 0, sizeof(local));
		memset(&peer, 0, sizeof(peer));
		length = sizeof(local);
		getsockname(fd, reinterpret_cast<sockaddr*>(&local), &length);
		length = sizeof(peer);
		bool connected =
		        !getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &length);

		std::ostringstream line;
		line << "Socket census: fd " << fd << " "
		     << ( type == SOCK_STREAM ? "stream" :
		          type == SOCK_DGRAM ? "datagram" : "other" )
		     << " local " << addressToString(local);
		if(connected) line << " peer " << addressToString(peer);

		bool inet = local.ss_family == AF_INET || local.ss_family == AF_INET6;
		if(inet && type == SOCK_STREAM && connected)
		{
			tcp_info info;
			memset(&info, 0, sizeof(info));
			length = sizeof(info);
			if(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length))
				line << " segments out " << info.tcpi_segs_out
				     << " in " << info.tcpi_segs_in
				     << ", with data out " << info.tcpi_data_segs_out
				     << " in " << info.tcpi_data_segs_in
				     << ", bytes out " << info.tcpi_bytes_acked
				     << " in " << info.tcpi_bytes_received
				     << ", retransmitted " << info.tcpi_total_retrans;
		}
		RsInfo() << line.str();
	}
	closedir(dir);
}

#else // def __linux__

void rsLogSocketCensus() {}

#endif // def __linux__
