/*******************************************************************************
 * libretroshare/src/retroshare: rsiface.h                                     *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2004-2006 by Robert Fernie <retroshare@lunamutt.com>              *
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

#include "rstypes.h"

#include <map>
#include <functional>

class RsServer;
class RsInit;
struct RsPeerCryptoParams;
class RsControl;

/// RsInit -> Configuration Parameters for RetroShare Startup
RsInit* InitRsConfig();

/* extract various options for GUI */
const char   *RsConfigDirectory(RsInit *config);
bool    RsConfigStartMinimised(RsInit *config);
void    CleanupRsConfig(RsInit *);


// Called First... (handles comandline options) 
int InitRetroShare(int argc, char **argv, RsInit *config);

/**
 * Pointer to global instance of RsControl needed to expose JSON API
 * @jsonapi{development}
 */
extern RsControl* rsControl;

class RsConfigMgr;

/** The Main Interface Class - for controlling the server */
class RsControl
{
public:
	/// TODO: This should return a reference instead of a pointer!
	static RsControl* instance();
	/// Creates the control object, and with it the events service. A shutdown
	/// stops that service: when the same process runs the core again, this
	/// starts it again, before the login.
	static void earlyInitNotificationSystem();

	/* Real Startup Fn */
	virtual int StartupRetroShare() = 0;

    virtual RsConfigMgr *configManager() const =0;

    /**
	 * @brief Check if core is fully ready, true only after StartupRetroShare()
	 *	finish and before rsGlobalShutDown() begin
	 * @jsonapi{development}
	 */
	virtual bool isReady() = 0;

	virtual void ConfigFinalSave() = 0;

	/**
	 * @brief Turn off RetroShare. Over the JSON API the call goes through
	 *	requestShutdown(): a front end that set a shutdown request handler, such
	 *	as the Qt GUI, quits through its own shutdown path.
	 * @jsonapi{development,manualwrapper}
	 */
	virtual void rsGlobalShutDown() = 0;

	virtual bool getPeerCryptoDetails(
	        const RsPeerId& ssl_id,RsPeerCryptoParams& params ) = 0;
	/**
	 * @brief Get the name and version of the libraries libretroshare is built
	 *	with (OpenSSL, SQLite, zlib...)
	 * @jsonapi{development}
	 * @param[out] libraries storage for the name and version of each library
	 */
	virtual void getLibraries(std::list<RsLibraryInfo> &libraries) = 0;

	/**
	 * @brief Set shutdown callback, useful if main runlop is controlled by
	 *	another entity such as QCoreApplication
	 * @param callback function to call when shutdown is almost complete
	 */
	virtual void setShutdownCallback(const std::function<void(int)>& callback) = 0;

	/**
	 * @brief Set the handler requestShutdown() hands the request to. A front
	 *	end whose main loop must be left before the core stops, such as
	 *	QCoreApplication, sets it and calls rsGlobalShutDown() itself once that
	 *	loop is left.
	 * @param handler function asking the front end to quit, called from a
	 *	thread of the library; an empty function removes it
	 */
	virtual void setShutdownRequestHandler(const std::function<void()>& handler) = 0;

	/**
	 * @brief Ask RetroShare to quit: call the handler set with
	 *	setShutdownRequestHandler(), or rsGlobalShutDown() when none is set.
	 */
	virtual void requestShutdown() = 0;

protected:
	virtual ~RsControl() {}	// should not be used, hence it's private.
};

