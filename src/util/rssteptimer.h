/*******************************************************************************
 * libretroshare/src/util: rssteptimer.h                                       *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright (C) 2026  RetroShare Team <contact@retroshare.cc>                 *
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

#include <chrono>
#include <string>

#include "util/rsdebug.h"

/** Times the steps of a one-off sequence (the login, a network reset): one
 * "<tag> <step> <ms> ms" line per step that took at least thresholdMs, and a
 * "<tag> total <ms> ms" line when the timer goes out of scope. */
class RsStepTimer
{
public:
	explicit RsStepTimer(const std::string& tag, long thresholdMs = 20) :
	    mTag(tag), mThresholdMs(thresholdMs), mStart(Clock::now()),
	    mLast(mStart) {}

	~RsStepTimer()
	{
		const long totalMs = msSince(mStart);
		if(totalMs >= mThresholdMs)
			RsInfo() << mTag << " total " << totalMs << " ms";
	}

	void step(const std::string& name)
	{
		const long ms = msSince(mLast);
		mLast = Clock::now();
		if(ms >= mThresholdMs)
			RsInfo() << mTag << " " << name << " " << ms << " ms";
	}

private:
	typedef std::chrono::steady_clock Clock;

	static long msSince(Clock::time_point t)
	{
		return static_cast<long>(
		            std::chrono::duration_cast<std::chrono::milliseconds>(
		                Clock::now() - t ).count() );
	}

	const std::string mTag;
	const long mThresholdMs;
	const Clock::time_point mStart;
	Clock::time_point mLast;
};
