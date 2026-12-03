/*
 * RetroShare
 *
 * Copyright (C) 2016-2022  Gioacchino Mazzurco <gio@retroshare.cc>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 * SPDX-FileCopyrightText: Retroshare Team <contact@retroshare.cc>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

package org.retroshare.service;

import android.app.Service;
import android.os.IBinder;
import android.os.Bundle;
import android.content.Context;
import android.content.Intent;
import android.util.Log;
import android.app.ActivityManager;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;


public class RetroShareServiceAndroid extends Service
{
    public static final int DEFAULT_JSON_API_PORT = 9092;
    public static final String DEFAULT_JSON_API_BINDING_ADDRESS = "127.0.0.1";

    static { System.loadLibrary("retroshare"); }

    public static void start(
        Context ctx, int jsonApiPort, String jsonApiBindAddress )
    {
        Log.d(TAG, "start");
        Intent intent = new Intent(ctx, RetroShareServiceAndroid.class);
        intent.putExtra(JSON_API_PORT_KEY, jsonApiPort);
        intent.putExtra(JSON_API_BIND_ADDRESS_KEY, jsonApiBindAddress);
        ctx.startService(intent);
    }

    public static void stop(Context ctx)
    {
        Log.d(TAG, "stop");
        ctx.stopService(new Intent(ctx, RetroShareServiceAndroid.class));
    }

    public static boolean isRunning(Context ctx)
    {
        Log.d(TAG, "isRunning");
        ActivityManager manager =
            (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
        for( ActivityManager.RunningServiceInfo service :
            manager.getRunningServices(Integer.MAX_VALUE) )
            if( RetroShareServiceAndroid.class.getName()
                            .equals(service.service.getClassName()) )
                return true;
        return false;
    }

    /**
     * @return the passwd the web interface is reachable with, empty when the
     * web interface is not running. Meant for the embedding application to show
     * it to the user, as it is generated per installation.
     */
    public static String getWebUiPasswd() { return sWebUiPasswd; }

    /**
     * The passwd has to survive service restarts, or the one the user was given
     * stops working the next time the service comes up — which happens on its
     * own, the service being START_STICKY and restarted after task removal. So
     * it is generated once and kept in the private data directory.
     */
    private String loadOrCreateWebUiPasswd()
    {
        File passwdFile = new File(getFilesDir(), WEBUI_PASSWD_FILE_NAME);

        if(passwdFile.isFile())
        {
            InputStream in = null;
            try
            {
                in = new FileInputStream(passwdFile);
                byte[] buf = new byte[64];
                int len = in.read(buf);
                if(len > 0)
                {
                    String stored = new String(buf, 0, len, "UTF-8").trim();
                    if(!stored.isEmpty()) return stored;
                }
            }
            catch(IOException e)
            {
                Log.e(TAG, "Failure reading " + passwdFile + " " + e.getMessage());
            }
            finally
            {
                try { if(in != null) in.close(); }
                catch(IOException e) { /* nothing useful to do about it */ }
            }
        }

        String generated = generateWebUiPasswd();

        OutputStream out = null;
        try
        {
            out = new FileOutputStream(passwdFile);
            out.write(generated.getBytes("UTF-8"));
        }
        catch(IOException e)
        {
            Log.e(
                TAG,
                "Failure storing the web interface passwd in " + passwdFile +
                ", it will change at the next start: " + e.getMessage() );
        }
        finally
        {
            try { if(out != null) out.close(); }
            catch(IOException e) { /* nothing useful to do about it */ }
        }

        return generated;
    }

    private static String generateWebUiPasswd()
    {
        byte[] raw = new byte[9];
        new SecureRandom().nextBytes(raw);
        StringBuilder sb = new StringBuilder(raw.length * 2);
        for(byte b : raw) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    public static Context getServiceContext()
    {
        if(sServiceContext == null)
        {
            Log.e(TAG, "getServiceContext() called before onCreate");
            throw new NullPointerException();
        }
        return sServiceContext;
    }

    @Override
    public int onStartCommand(
        Intent intent, int flags, int startId )
    {
        if(intent == null)
        {
            Log.i(TAG, "onStartCommand called without intent");
            return Service.START_REDELIVER_INTENT;
        }

        /* Debug probe, util/rssocketcensus.cc: a debuggable APK logs its
         * sockets with the MobileLink traffic log, a release APK does not. */
        if( (getApplicationInfo().flags &
             android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0 )
        {
            try { android.system.Os.setenv("RS_SOCKET_CENSUS", "1", false); }
            catch(android.system.ErrnoException e)
            { Log.w(TAG, "RS_SOCKET_CENSUS not set: " + e); }
        }

        int jsonApiPort = DEFAULT_JSON_API_PORT;
        String jsonApiBindAddress = DEFAULT_JSON_API_BINDING_ADDRESS;

        Bundle args = intent.getExtras();
        if(args.containsKey(JSON_API_PORT_KEY))
            jsonApiPort = args.getInt(JSON_API_PORT_KEY);
        if(args.containsKey(JSON_API_BIND_ADDRESS_KEY))
            jsonApiBindAddress =
                args.getString(JSON_API_BIND_ADDRESS_KEY);

        /* The web interface is served by the JSON API server out of a plain
         * directory, so the assets have to be on the filesystem first. When they
         * are not shipped — a build without the retroshare-webui sibling
         * repository — webUiDirectory stays empty and the core starts the JSON
         * API alone, exactly as before. */
        String webUiDirectory = "";
        String webUiPasswd = "";
        File webUiDir = new File(getFilesDir(), WEBUI_DIR_NAME);
        if(AssetHelper.copyAssetDir(
               this, WEBUI_DIR_NAME, webUiDir.getAbsolutePath() ))
        {
            webUiDirectory = webUiDir.getAbsolutePath();

            if(args.containsKey(WEBUI_PASSWD_KEY))
                webUiPasswd = args.getString(WEBUI_PASSWD_KEY);
            else webUiPasswd = loadOrCreateWebUiPasswd();

            sWebUiPasswd = webUiPasswd;
            /* Never log the passwd itself: logcat is readable through adb and
             * ends up in bug reports. The embedding application gets it from
             * getWebUiPasswd(). */
            Log.i(
                TAG,
                "Web interface passwd set (" +
                (args.containsKey(WEBUI_PASSWD_KEY) ?
                     "supplied by the caller" :
                     "kept in " + new File(getFilesDir(), WEBUI_PASSWD_FILE_NAME)) +
                ")" );
            Log.i(
                TAG,
                "Web interface enabled, files at " + webUiDirectory +
                ", reachable on http://" + jsonApiBindAddress + ":" +
                jsonApiPort );
        }
        else Log.i(TAG, "No web interface assets, starting the JSON API alone");

        ErrorConditionWrap ec = nativeStart(
            jsonApiPort, jsonApiBindAddress, webUiDirectory, webUiPasswd );
        if(ec.toBool()) Log.e(TAG, "onStartCommand(...) " + ec.toString());

        return super.onStartCommand(intent, flags, startId);
    }

    @Override
    public void onCreate ()
    {
        super.onCreate();
        sServiceContext = this;
        sInstance = this;
    }

    @Override
    public void onDestroy()
    {
        ErrorConditionWrap ec = nativeStop();
        if(ec.toBool()) Log.e(TAG, "onDestroy() " + ec.toString());
        sServiceContext = null;
        sInstance = null;
        super.onDestroy();
    }

    /** The running service, for libretroshare's calls on its own threads. */
    private static RetroShareServiceAndroid sInstance;

    /**
     * Called by libretroshare, on one of its threads (MobileLink): true when
     * this phone may sleep, in background with a connected home that spares
     * it; false when it must stay awake. The application's service overrides
     * onMobileLinkSleepAllowed() to act on it.
     */
    protected static void mobileLinkSleepAllowedChanged(boolean allowed)
    {
        RetroShareServiceAndroid service = sInstance;
        if(service != null) service.onMobileLinkSleepAllowed(allowed);
    }

    /**
     * Called by libretroshare, on one of its threads (MobileLink), when
     * something arrives while this phone may sleep: the application's service
     * overrides onMobileLinkWakeUp() to keep it awake long enough to handle
     * it.
     */
    protected static void mobileLinkWakeUp()
    {
        RetroShareServiceAndroid service = sInstance;
        if(service != null) service.onMobileLinkWakeUp();
    }

    /** See mobileLinkSleepAllowedChanged(). Does nothing here. */
    protected void onMobileLinkSleepAllowed(boolean allowed) {}

    /** See mobileLinkWakeUp(). Does nothing here. */
    protected void onMobileLinkWakeUp() {}

    /**
     * MobileLink: sends a keep-alive to the homes and waits up to
     * timeoutSeconds for one of them to answer. Blocks: call it off the main
     * thread.
     */
    protected static native boolean nativeMobileLinkKeepAlive(int timeoutSeconds);

    /** MobileLink: the keep-alive interval, in seconds; 0 before login. */
    protected static native int nativeMobileLinkKeepAliveInterval();

    /**
     * MobileLink: sets the keep-alive interval, in seconds, and tells the
     * homes. Saved. Does nothing before login.
     */
    protected static native void nativeMobileLinkSetKeepAliveInterval(int seconds);

    @Override
	public IBinder onBind(Intent arg0) { return null; }

    private static final String JSON_API_PORT_KEY =
        RetroShareServiceAndroid.class.getCanonicalName() +
        "/JSON_API_PORT_KEY";

    private static final String JSON_API_BIND_ADDRESS_KEY =
        RetroShareServiceAndroid.class.getCanonicalName() +
        "/JSON_API_BIND_ADDRESS_KEY" ;

    private static final String WEBUI_PASSWD_KEY =
        RetroShareServiceAndroid.class.getCanonicalName() +
        "/WEBUI_PASSWD_KEY" ;

    /** Where the web interface assets get extracted, under the private data
     *  directory of the application, which is the only place a service can
     *  count on being able to write to. */
    private static final String WEBUI_DIR_NAME = "webui";

    private static final String WEBUI_PASSWD_FILE_NAME = "webui_passwd";

    private static final String TAG = "RetroShareServiceAndroid.java";

    private static Context sServiceContext;

    private static String sWebUiPasswd = "";

    protected static native ErrorConditionWrap nativeStart(
        int jsonApiPort, String jsonApiBindAddress,
        String webUiDirectory, String webUiPasswd );

    protected static native ErrorConditionWrap nativeStop();
}
