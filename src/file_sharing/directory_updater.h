/*******************************************************************************
 * libretroshare/src/file_sharing: directory_updater.h                         *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2016 by Mr.Alice <mralice@users.sourceforge.net>                  *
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
 ******************************************************************************/

// This class crawls the given directry hierarchy and updates it. It does so by calling the
// shared file list source. This source may be of two types:
// 	- local: directories are crawled n disk and files are hashed / requested from a cache
// 	- remote: directories are requested remotely to a providing client
//
#include "file_sharing/hash_cache.h"
#include "file_sharing/directory_storage.h"
#include "util/rstime.h"

#include <atomic>

class LocalDirectoryUpdater: public HashStorageClient, public RsTickingThread
{
public:
    LocalDirectoryUpdater(HashStorage *hash_cache,LocalDirectoryStorage *lds) ;
    virtual ~LocalDirectoryUpdater() {}

    void forceUpdate(bool add_safe_delay);
    bool inDirectoryCheck() const ;

    /**
     * @brief Number of sweeps of the shared directories started so far, the current one included.
     */
    uint32_t sweepsStarted() const { return mSweepsStarted; }

    /**
     * @brief Number, as counted by sweepsStarted(), of the last sweep that went through everything: every shared
     * directory was there and no file was left for later. 0 when there has been none. A file that is in the
     * shared directories has been seen by such a sweep, and either has its hash or waits in the hashing queue.
     */
    uint32_t lastCompleteSweep() const { return mLastCompleteSweep; }
	void togglePauseHashingProcess();
	bool hashingProcessPaused();

    void setHashSalt(const RsFileHash& hash) { mHashSalt = hash; }
    const RsFileHash& hashSalt() const { return mHashSalt; }

    void setFileWatchPeriod(int seconds) ;
    uint32_t fileWatchPeriod() const ;

    void setFollowSymLinks(bool b) ;
    bool followSymLinks() const ;

    void setEnabled(bool b) ;
    bool isEnabled() const ;

    void setIgnoreLists(const std::list<std::string>& ignored_prefixes,const std::list<std::string>& ignored_suffixes,uint32_t ignore_flags) ;
    bool getIgnoreLists(std::list<std::string>& ignored_prefixes,std::list<std::string>& ignored_suffixes,uint32_t& ignore_flags) const ;

	void setMaxShareDepth(uint32_t i) ;
	int  maxShareDepth() const;

	void setIgnoreDuplicates(bool b) ;
	bool ignoreDuplicates() const;

protected:
	void threadTick() override; /// @see RsTickingThread

    virtual void hash_callback(uint32_t client_param, const std::string& name, const RsFileHash& hash, uint64_t size);
    virtual bool hash_confirm(uint32_t client_param) ;
    virtual bool hash_requests_pending() const ;

    void recursUpdateSharedDir(const std::string& cumulated_path, DirectoryStorage::EntryIndex indx, std::set<std::string>& existing_directories, std::set<std::string>& current_branch_real_paths, uint32_t current_depth,bool& files_not_ready);
    bool sweepSharedDirectories(bool &some_files_not_ready);

private:
	bool filterFile(const std::string& fname) const ;	// reponds true if the file passes the ignore lists test.

    HashStorage *mHashCache ;
    LocalDirectoryStorage *mSharedDirectories ;

    RsFileHash mHashSalt ;

    std::atomic<rstime_t> mLastSweepTime;
    rstime_t mLastTSUpdateTime;

    // Progress of the sweep, sent as SCANNING_FILE events. Only used by the sweep itself.

    void sweepingFile(const std::string& path);

    uint64_t mSweptFiles ;
    double mLastSweepEventTime ;

    uint32_t mDelayBetweenDirectoryUpdates;
    std::atomic<bool> mIsEnabled ;
    bool mFollowSymLinks;
    bool mIgnoreDuplicates;
    std::atomic<bool> mNeedsFullRecheck ;
    std::atomic<bool> mIsChecking ;	// also read by the hashing thread
    std::atomic<bool> mForceUpdate ;

	std::atomic<uint32_t> mSweepsStarted ;
	std::atomic<uint32_t> mLastCompleteSweep ;

	uint32_t mIgnoreFlags ;
	uint32_t mMaxShareDepth ;

	std::list<std::string> mIgnoredPrefixes ;
	std::list<std::string> mIgnoredSuffixes ;
};

