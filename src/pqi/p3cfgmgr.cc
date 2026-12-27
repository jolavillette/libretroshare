/*******************************************************************************
 * libretroshare/src/pqi: p3cfgmgr.cc                                          *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2007-2008 by Robert Fernie, Retroshare Team.                      *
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
#include "util/rsdir.h"
//#include "retroshare/rspeers.h"
#include "pqi/p3cfgmgr.h"
#include "pqi/authssl.h"
#include "pqi/pqibin.h"
#include "pqi/pqistore.h"
#include <errno.h>
#include <chrono>
#include <functional>
#if defined(__linux__) || defined(__APPLE__)
#include <pthread.h>
#endif
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>
#include <thread>
#include <rsserver/p3face.h>
#include <util/rsdiscspace.h>
#include "util/rsstring.h"
#include "util/rssteptimer.h"

#include "rsitems/rsconfigitems.h"
#include "util/rsdebug.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <map>
#include <memory>
#include <mutex>
#include <system_error>
#include <thread>
#include <vector>

#ifdef WINDOWS_SYS
#include <windows.h>
#else
#include <time.h>
#endif

/*
#define CONFIG_DEBUG 1
*/
#define BACKEDUP_SAVE

/* Each config file is sealed with the node key: one RSA decryption per file,
 * around 10 ms on a phone. p3ConfigMgr::loadConfiguration() reads and decrypts
 * all the files in parallel first, and p3Config::loadAttempt() takes its file
 * from here instead of reading it again. */
static std::mutex sDecryptedFilesMtx;
static std::map<std::string, std::unique_ptr<BinEncryptedFileInterface>>
        sDecryptedFiles;

/* RS_CONFIG_DECRYPT_PROBE=1 logs one CONFIG-DECRYPT line per file (thread,
 * size, start and wall time of the read and decryption), one per thread
 * (files, start, wall and CPU time) and a summary.
 * RS_CONFIG_DECRYPT_THREADS=<n> sets the number of threads, to compare. */
static double threadCpuMs()
{
#ifdef WINDOWS_SYS
	FILETIME c, e, k, u;
	if(!GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u))
		return -1;
	auto ms = [](const FILETIME& f)
	{ return double(uint64_t(f.dwHighDateTime) << 32 | f.dwLowDateTime) / 1e4; };
	return ms(k) + ms(u);
#else
	timespec ts;
	if(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0)
		return -1;
	return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
#endif
}

static double msSince(std::chrono::steady_clock::time_point t0)
{
	return std::chrono::duration<double, std::milli>(
	            std::chrono::steady_clock::now() - t0 ).count();
}

static std::string baseName(const std::string& path)
{
	size_t p = path.find_last_of("/\\");
	return p == std::string::npos ? path : path.substr(p + 1);
}

static void decryptFilesAhead(const std::vector<std::string>& files)
{
	static const bool probe = getenv("RS_CONFIG_DECRYPT_PROBE") != nullptr;
	const auto t0 = std::chrono::steady_clock::now();

	std::vector<std::unique_ptr<BinEncryptedFileInterface>> bios(files.size());
	std::atomic<size_t> next(0);

	auto worker = [&](size_t thread)
	{
		const auto w0 = std::chrono::steady_clock::now();
		const double cpu0 = probe ? threadCpuMs() : 0;
		size_t done = 0;

		for(size_t i = next++; i < files.size(); i = next++)
		{
			const auto f0 = std::chrono::steady_clock::now();
			std::unique_ptr<BinEncryptedFileInterface> bio(
			            new BinEncryptedFileInterface(
			                files[i].c_str(),
			                BIN_FLAGS_HASH_DATA | BIN_FLAGS_READABLE ));
			const bool ok = bio->decryptAll();
			if(probe)
				RsInfo() << "CONFIG-DECRYPT file " << baseName(files[i])
				         << " thread " << thread
				         << " bytes " << bio->getFileSize()
				         << " ms " << msSince(f0)
				         << " start_ms " << std::chrono::duration<double, std::milli>(f0 - t0).count()
				         << (ok ? "" : " FAILED");
			if(ok)
				bios[i] = std::move(bio);
			++done;
		}

		if(probe)
			RsInfo() << "CONFIG-DECRYPT thread " << thread << " files " << done
			         << " start_ms " << std::chrono::duration<double, std::milli>(w0 - t0).count()
			         << " wall_ms " << msSince(w0)
			         << " cpu_ms " << threadCpuMs() - cpu0;
	};

	size_t nThreads = std::max(1u, std::thread::hardware_concurrency());
	if(const char* e = getenv("RS_CONFIG_DECRYPT_THREADS"))
		if(atoi(e) > 0)
			nThreads = size_t(atoi(e));
	nThreads = std::min<size_t>(nThreads, files.size());

	std::vector<std::thread> threads;
	for(size_t t = 1; t < nThreads; ++t)
	{
		try { threads.emplace_back(worker, t); }
		catch(const std::system_error&) { break; } // this thread does the rest
	}
	worker(0);
	for(std::thread& t : threads)
		t.join();

	if(probe)
		RsInfo() << "CONFIG-DECRYPT total files " << files.size()
		         << " threads " << threads.size() + 1
		         << " hardware_concurrency " << std::thread::hardware_concurrency()
		         << " wall_ms " << msSince(t0);

	std::lock_guard<std::mutex> lock(sDecryptedFilesMtx);
	for(size_t i = 0; i < files.size(); ++i)
		if(bios[i])
			sDecryptedFiles[files[i]] = std::move(bios[i]);
}

static BinEncryptedFileInterface* takeDecryptedFile(const std::string& fname)
{
	std::lock_guard<std::mutex> lock(sDecryptedFilesMtx);
	auto it = sDecryptedFiles.find(fname);
	if(it == sDecryptedFiles.end())
		return nullptr;

	BinEncryptedFileInterface* bio = it->second.release();
	sDecryptedFiles.erase(it);
	return bio;
}



p3ConfigMgr::p3ConfigMgr(std::string dir)
        :basedir(dir), cfgMtx("p3ConfigMgr"),
	mConfigSaveActive(true)
{
}

void	p3ConfigMgr::tick(CheckPriority T)
{
    /* disable saving before exit */

    if(!mConfigSaveActive)
        return;

    if(!RsDiscSpace::checkForDiscSpace(RS_CONFIG_DIRECTORY))
    {
        RsErr() << "Cannot save configuration: disk full!";
        return;
    }

    saveConfig(T);
}


void p3ConfigMgr::saveConfiguration()
{
	if(!RsDiscSpace::checkForDiscSpace(RS_CONFIG_DIRECTORY))
		return ;

    saveConfig(CheckPriority::SAVE_WHEN_CLOSING);
}

static bool configFileBusy(const std::string& cfg);

void p3ConfigMgr::saveConfig(CheckPriority t)
{
	bool ok= true;

	RsStackMutex stack(cfgMtx);  /***** LOCK STACK MUTEX ****/

	// completeConfiguration() made the last saves: a save started now could
	// still be running when the services are deleted
	if(!mConfigSaveActive)
		return;

	const bool periodic = (t != CheckPriority::SAVE_WHEN_CLOSING);

	std::list<pqiConfig *>::iterator it;
	for(it = mConfigs.begin(); it != mConfigs.end(); ++it)
	{
		const bool background = periodic && (*it)->saveInBackground();

		// The previous save of this file is still being written or put in
		// place: the config keeps its change flags for a later check.
		if(background && configFileBusy((*it)->Filename()))
			continue;

        if ((*it)->HasConfigChanged(t))
		{
#ifdef CONFIG_DEBUG
			std::cerr << "p3ConfigMgr::globalSaveConfig() Saving Element: ";
			std::cerr << *it;
			std::cerr << std::endl;
#endif
			ok &= background ? (*it)->saveConfigurationInBackground(t)
			                 : (*it)->saveConfiguration();
		}
	}
}


void p3ConfigMgr::loadConfiguration()
{
	std::vector<std::string> files;
	for(pqiConfig* conf : mConfigs)
		files.push_back(conf->Filename());
	decryptFilesAhead(files);

	loadConfig();

	/* the files that no p3Config took */
	std::lock_guard<std::mutex> lock(sDecryptedFilesMtx);
	sDecryptedFiles.clear();
}

void p3ConfigMgr::loadConfig()
{
	std::list<pqiConfig *>::iterator cit;
	RsFileHash dummyHash ;
	RsStepTimer timer("LOGIN-TIMING config");
	for (cit = mConfigs.begin(); cit != mConfigs.end(); ++cit)
	{
#ifdef CONFIG_DEBUG
		std::cerr << "p3ConfigMgr::loadConfig() Element: ";
		std::cerr << *cit <<" Dummy Hash: " << dummyHash;
		std::cerr << std::endl;
#endif

		(*cit)->loadConfiguration(dummyHash);
		timer.step((*cit)->Filename());

		/* force config to NOT CHANGED */
        (*cit)->resetChanges();
	}

	return;
}


void	p3ConfigMgr::addConfiguration(std::string file, pqiConfig *conf)
{
	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/

	/* construct filename */
	std::string filename = basedir;
	if (basedir != "")
	{
		filename += "/";
	}
	filename += "config/";
	filename += file;

	std::list<pqiConfig *>::iterator cit = std::find(mConfigs.begin(),mConfigs.end(),conf);
	if (cit != mConfigs.end())
	{
		std::cerr << "p3Config::addConfiguration() Config already added";
		std::cerr << std::endl;
		std::cerr << "\tOriginal filename " << (*cit)->Filename();
		std::cerr << std::endl;
		std::cerr << "\tIgnoring new filename " << filename;
		std::cerr << std::endl;
		return;
	}
	// Also check that the filename is not already registered for another config

	for(std::list<pqiConfig*>::iterator it = mConfigs.begin(); it!= mConfigs.end();)
		if((*it)->filename == filename)
		{
			std::cerr << "(WW) Registering a config for file \"" << filename << "\" that is already registered. Replacing previous component." << std::endl;
			it = mConfigs.erase(it);
		}
		else
			++it;

	conf->setFilename(filename);// (cyril) this is quite terrible. The constructor of pqiConfig should take the filename as parameter and hold the information.
	mConfigs.push_back(conf);
}


static void finishConfigFileCommits();

void    p3ConfigMgr::completeConfiguration()
{
	saveConfiguration();

	{
		RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/
		mConfigSaveActive = false;
	}

	// the last saves are on the disk and in place before the program goes on
	finishConfigFileCommits();
}



namespace {
// Config files whose current copy failed to load while the backup (.tmp)
// loaded. At their next save the bad copy is removed, not renamed over the
// backup, which stays the only good copy until the new one is on the disk.
std::mutex sBadCurrentMtx;
std::set<std::string> sBadCurrentFiles;

// Puts the files written by p3Config::saveConfig() in place, on a thread of
// its own: the flush to the disk that must come before the renames can take a
// few hundred ms on a hard disk, and the core tick does not wait for it. Until
// the renames, the previous copy of the file stays the good one.
class ConfigFileCommitter
{
public:
	struct Commit
	{
		std::string newCfg, newSign, cfg, sign;
	};

	// Never destroyed: its thread can still be waiting when the static
	// objects are destroyed at exit.
	static ConfigFileCommitter& instance()
	{
		static ConfigFileCommitter* committer = new ConfigFileCommitter;
		return *committer;
	}

	// Returns once no commit of this config file is pending, so that its
	// "_new" files can be written again.
	void waitIdle(const std::string& cfg)
	{
		std::unique_lock<std::mutex> lock(mMtx);
		mCond.wait(lock, [&]() { return mPending.count(cfg) == 0; });
	}

	void push(const Commit& c)
	{
		std::lock_guard<std::mutex> lock(mMtx);

		// started first: if it cannot start, nothing is left pending
		if(!mThread.joinable())
		{
			mStop = false;
			mThread = std::thread(&ConfigFileCommitter::run, this);
		}

		mPending.insert(c.cfg);
		mQueue.push_back(c);
		mCond.notify_all();
	}

	// Marks this config file as pending while it is written on another
	// thread: waitIdle() and drainAndStop() wait for it too. The entry ends
	// with the commit pushed for it, or with release().
	// Returns false if the file is already pending.
	bool tryReserve(const std::string& cfg)
	{
		std::lock_guard<std::mutex> lock(mMtx);
		return mPending.insert(cfg).second;
	}

	void release(const std::string& cfg)
	{
		std::lock_guard<std::mutex> lock(mMtx);
		mPending.erase(cfg);
		mCond.notify_all();
	}

	bool isPending(const std::string& cfg)
	{
		std::lock_guard<std::mutex> lock(mMtx);
		return mPending.count(cfg) > 0;
	}

	// Returns once every pending commit is done, and ends the thread.
	void drainAndStop()
	{
		{
			std::unique_lock<std::mutex> lock(mMtx);
			mCond.wait(lock, [&]() { return mPending.empty(); });
			mStop = true;
			mCond.notify_all();
		}
		if(mThread.joinable())
			mThread.join();
	}

private:
	void run()
	{
		std::unique_lock<std::mutex> lock(mMtx);

		for(;;)
		{
			mCond.wait(lock, [&]() { return mStop || !mQueue.empty(); });

			if(mQueue.empty())
				return;

			Commit c = mQueue.front();
			mQueue.pop_front();

			lock.unlock();
			commit(c);
			lock.lock();

			mPending.erase(c.cfg);
			mCond.notify_all();
		}
	}

	static void commit(const Commit& c)
	{
		// On the disk before the renames: a rename can reach the disk before
		// the data of the file it names.
		if(!RsDirUtil::syncFileToDisk(c.newCfg) || !RsDirUtil::syncFileToDisk(c.newSign))
			RsWarn() << "Could not flush " << c.newCfg << " to the disk";

		bool currentIsBad;
		{
			std::lock_guard<std::mutex> lock(sBadCurrentMtx);
			currentIsBad = sBadCurrentFiles.count(c.cfg) > 0;
		}

		if(currentIsBad)
		{
			// keep the backup, which loaded, and drop the copy that did not
			if(RsDirUtil::fileExists(c.cfg)) RsDirUtil::removeFile(c.cfg);
			if(RsDirUtil::fileExists(c.sign)) RsDirUtil::removeFile(c.sign);
		}
		else if( (RsDirUtil::fileExists(c.cfg) && !RsDirUtil::renameFile(c.cfg, c.cfg + ".tmp")) ||
		         (RsDirUtil::fileExists(c.sign) && !RsDirUtil::renameFile(c.sign, c.sign + ".tmp")) )
		{
			RsErr() << "Failed to rename " << c.cfg << " and its signature to .tmp: " << c.newCfg << " not used";
			return;
		}

		if(!RsDirUtil::renameFile(c.newCfg, c.cfg) || !RsDirUtil::renameFile(c.newSign, c.sign))
		{
			RsErr() << "Failed to rename " << c.newCfg << " to " << c.cfg;
			return;
		}

		std::lock_guard<std::mutex> lock(sBadCurrentMtx);
		sBadCurrentFiles.erase(c.cfg);
	}

	std::mutex mMtx;
	std::condition_variable mCond;
	std::deque<Commit> mQueue;
	std::set<std::string> mPending;
	std::thread mThread;
	bool mStop = false;
};

// Runs the background saves (p3Config::saveConfigurationInBackground()) one
// after the other on a thread of its own, started at the first one and kept:
// creating a thread for each save, on the core loop, can take over 100 ms on
// a busy Windows machine. The flushes and renames stay on ConfigFileCommitter's
// thread, so that they never wait for a save. Never destroyed, and its thread
// never ends: it waits for the next save until the process exits; the
// reservations in ConfigFileCommitter make completeConfiguration() wait for
// the saves under way.
class BackgroundSaver
{
public:
	static BackgroundSaver& instance()
	{
		static BackgroundSaver* saver = new BackgroundSaver;
		return *saver;
	}

	// Throws std::system_error if its thread cannot be started; the task is
	// then not queued.
	void run(std::function<void()> task)
	{
		std::lock_guard<std::mutex> lock(mMtx);

		if(!mThread.joinable())
			mThread = std::thread(&BackgroundSaver::loop, this);

		mTasks.push_back(std::move(task));
		mCond.notify_one();
	}

private:
	void loop()
	{
#if defined(__linux__)
		pthread_setname_np(pthread_self(), "config save");
#elif defined(__APPLE__)
		pthread_setname_np("config save");
#endif
		std::unique_lock<std::mutex> lock(mMtx);

		for(;;)
		{
			mCond.wait(lock, [&]() { return !mTasks.empty(); });

			std::function<void()> task = std::move(mTasks.front());
			mTasks.pop_front();

			lock.unlock();
			task();
			lock.lock();
		}
	}

	std::mutex mMtx;
	std::condition_variable mCond;
	std::deque<std::function<void()>> mTasks;
	std::thread mThread;
};

ConfigFileCommitter::Commit configCommit(const std::string& cfgFname)
{
	return { cfgFname + "_new", cfgFname + ".sgn" + "_new",
	         cfgFname, cfgFname + ".sgn" };
}

// Writes the items, encrypted, to the "_new" file of cfgFname and returns its
// hash. The stream takes the serialiser, and the items unless cleanup is false.
// The file is closed on return, before the renames (needed on Windows).
RsFileHash writeConfigItems( RsSerialiser* rss, const std::string& cfgFname,
                             const std::list<RsItem *>& items, bool cleanup )
{
	const std::string newCfgFname = configCommit(cfgFname).newCfg;

	BinEncryptedFileInterface *cfg_bio = new BinEncryptedFileInterface(
	            newCfgFname.c_str(), BIN_FLAGS_HASH_DATA | BIN_FLAGS_WRITEABLE );

	pqiSSLstore stream( rss, RsPeerId(), cfg_bio,
	                    BIN_FLAGS_WRITEABLE | (cleanup ? 0 : BIN_FLAGS_NO_DELETE) );

	if(!stream.encryptedSendItems(items))
		throw std::runtime_error("(EE) Error while writing config file " + cfgFname + ": file dropped!!");

	return cfg_bio->gethash();
}

// Signs the hash of the config file into its ".sgn_new" file.
void writeConfigSignature(const std::string& cfgFname, const RsFileHash& strHash)
{
	std::string signature;

	if(!AuthSSL::getAuthSSL()->SignData(strHash.toByteArray(),strHash.SIZE_IN_BYTES, signature))
		throw std::runtime_error("(EE) Error while signing config file " + cfgFname + ": file dropped!!");

	const std::string newSignFname = configCommit(cfgFname).newSign;
	BinMemInterface signbio(signature.c_str(), signature.length(), BIN_FLAGS_READABLE);

	if(!signbio.writetofile(newSignFname.c_str()))
		throw std::runtime_error("(EE) Error while writing to signature file " + newSignFname + ": file dropped!!");
}
}

static bool configFileBusy(const std::string& cfg)
{
	return ConfigFileCommitter::instance().isPending(cfg);
}

p3Config::p3Config()
	:pqiConfig()
{
	return;
}


bool p3Config::loadConfiguration(RsFileHash& /* loadHash */)
{
	return loadConfig();
}

bool p3Config::loadConfig()
{

#ifdef CONFIG_DEBUG
		std::cerr << "p3Config::loadConfig() loading Configuration\n File: " << Filename() << std::endl;
#endif

	bool pass = true;
	std::string cfgFname = Filename();
	std::string cfgFnameBackup = cfgFname + ".tmp";

	std::string signFname = Filename() +".sgn";
	std::string signFnameBackup = signFname + ".tmp";

	std::list<RsItem *> load;
	std::list<RsItem *>::iterator it;

	// try 1st attempt
	if(!loadAttempt(cfgFname, signFname, load))
	{

#ifdef CONFIG_DEBUG
		std::cerr << "p3Config::loadConfig() Failed to Load" << std::endl;
#endif

		/* bad load */
		for(it = load.begin(); it != load.end(); ++it)
		{
			delete (*it);
		}
		pass = false;

		load.clear();
	}

	// try 2nd attempt with backup files if first failed
	if(!pass)
	{
		if(!loadAttempt(cfgFnameBackup, signFnameBackup, load))
		{

#ifdef CONFIG_DEBUG
			std::cerr << "p3Config::loadConfig() Failed on 2nd Pass" << std::endl;
#endif

			/* bad load */
			for(it = load.begin(); it != load.end(); ++it)
			{
				delete (*it);
			}
			pass = false;
		}
		else
		{
			pass = true;
			std::lock_guard<std::mutex> lock(sBadCurrentMtx);
			sBadCurrentFiles.insert(cfgFname);
		}
	}



	if(pass)
		loadList(load);
	else
		return false;

	return pass;
}

bool p3Config::loadAttempt(const std::string& cfgFname,const std::string& signFname, std::list<RsItem *>& load)
{

#ifdef CONFIG_DEBUG
	std::cerr << "p3Config::loadAttempt() \nFilename: " << cfgFname <<  std::endl;
#endif


	uint32_t bioflags = BIN_FLAGS_HASH_DATA | BIN_FLAGS_READABLE;
	uint32_t stream_flags = BIN_FLAGS_READABLE;

	BinEncryptedFileInterface *bio = takeDecryptedFile(cfgFname);
	if(!bio)
		bio = new BinEncryptedFileInterface(cfgFname.c_str(), bioflags);
	pqiSSLstore stream(setupSerialiser(), RsPeerId(), bio, stream_flags);

	if(!stream.getEncryptedItems(load))
	{
#ifdef CONFIG_DEBUG
		std::cerr << "p3Config::loadAttempt() Error occurred trying to load Item" << std::endl;
#endif
		return false;
	}

	/* set hash */
	setHash(bio->gethash());

    // In order to check the signature that is stored on disk, we compute the hash of the current data (which should match the hash of the data on disc because we just read it),
    // and validate the signature from the disk on this data. The config file data is therefore hashed twice. Not a security issue, but
    // this is a bit inelegant.

	std::string signatureRead;
	RsFileHash strHash(Hash());

	BinFileInterface bfi(signFname.c_str(), BIN_FLAGS_READABLE);

    if(bfi.getFileSize() == 0)
        return false ;

    RsTemporaryMemory mem(bfi.getFileSize()) ;

    if(!bfi.readdata(mem,mem.size()))
		return false;

    // signature is stored as ascii so we need to convert it back to binary

    RsTemporaryMemory mem2(bfi.getFileSize()/2) ;

    if(!RsUtil::HexToBin(std::string((char*)(unsigned char*)mem,mem.size()),mem2,mem2.size()))
    {
        std::cerr << "Input string is not a Hex string!!"<< std::endl;
        return false ;
	}

	bool signature_checks = AuthSSL::getAuthSSL()->VerifyOwnSignBin(strHash.toByteArray(), RsFileHash::SIZE_IN_BYTES,mem2,mem2.size());

    std::cerr << "(II) checked signature of config file " << cfgFname << ": " << (signature_checks?"OK":"Wrong!") << std::endl;

    return signature_checks;
}

bool p3Config::saveConfiguration()
{
		return saveConfig();
}

static void finishConfigFileCommits()
{
	ConfigFileCommitter::instance().drainAndStop();
}

bool p3Config::saveConfig()
{
	const std::string cfgFname = Filename();

	// The previous save of this file can still be written in the background
	// or on its way to the disk: its "_new" files are not written again
	// before it is in place.
	ConfigFileCommitter::instance().waitIdle(cfgFname);

	bool cleanup = true;
	std::list<RsItem *> toSave;
	saveList(cleanup, toSave); // a service can keep its data locked until saveDone()
	bool done = false;

    std::cerr << "(II) Saving configuration file " << cfgFname << std::endl;
    bool ok = false;

    try
    {
        const RsFileHash strHash = writeConfigItems(setupSerialiser(), cfgFname, toSave, cleanup);

        // The items are written: the service's data can be unlocked.
        saveDone();
        done = true;

        writeConfigSignature(cfgFname, strHash);

        // The flush to the disk and the renames are done by ConfigFileCommitter
        ConfigFileCommitter::instance().push(configCommit(cfgFname));

        setHash(strHash);
        ok = true;
    }
    catch (std::runtime_error& e)
    {
        RsErr() << e.what();
        ok = false;
    }

    if(!done)
        saveDone(); // callback to inherited class to unlock any Mutexes protecting saveList() data
    return ok;
}

bool p3Config::saveConfigurationInBackground(RsConfigMgr::CheckPriority t)
{
	using Clock = std::chrono::steady_clock;
	auto msSince = [](Clock::time_point from)
	{ return std::chrono::duration<double, std::milli>(Clock::now() - from).count(); };

	const auto tStart = Clock::now();
	const std::string cfgFname = Filename();

	// p3ConfigMgr skips a busy file, this is not expected: the save waits for
	// the next check
	if(!ConfigFileCommitter::instance().tryReserve(cfgFname))
	{
		pqiConfig::IndicateConfigChanged(t);
		return true;
	}

	const double reserveMs = msSince(tStart);
	const auto tHandOver = Clock::now();

	try
	{
		BackgroundSaver::instance().run([this, cfgFname]() { saveReserved(cfgFname); });
	}
	catch(const std::system_error& e)
	{
		RsWarn() << cfgFname << ": no thread to save it (" << e.what() << "), saved on the calling thread";
		return saveReserved(cfgFname);
	}

	// the whole part of the calling thread, logged when it is long
	const double totalMs = msSince(tStart);
	if(totalMs >= 100)
		RsWarn() << "Self-monitor: configuration file " << cfgFname << ": "
		         << static_cast<long>(totalMs) << " ms on the calling thread to start its background save (reserve "
		         << static_cast<long>(reserveMs) << " ms, hand-over to the save thread " << static_cast<long>(msSince(tHandOver)) << " ms)";

	return true;
}

bool p3Config::saveReserved(const std::string& cfgFname)
{
	const auto t0 = std::chrono::steady_clock::now();

	bool cleanup = true;
	std::list<RsItem *> toSave;
	saveList(cleanup, toSave);

	if(!cleanup)
	{
		// the service's own items, not copies: written before saveDone()
		// unlocks them, so the service waits for the whole write
		RsWarn() << cfgFname << ": saveList() gave no copies, its data stays locked while the file is written";
		const bool ok = writeReservedFiles(setupSerialiser(), cfgFname, toSave, false, -1);
		saveDone();
		return ok;
	}

	saveDone();
	return writeReservedFiles( setupSerialiser(), cfgFname, toSave, true,
	                           std::chrono::duration<double, std::milli>(
	                               std::chrono::steady_clock::now() - t0 ).count() );
}

bool p3Config::writeReservedFiles( RsSerialiser* rss, const std::string& cfgFname,
                                   const std::list<RsItem *>& items, bool cleanup,
                                   double copyMs )
{
	const auto t0 = std::chrono::steady_clock::now();

	try
	{
		const RsFileHash strHash = writeConfigItems(rss, cfgFname, items, cleanup);
		writeConfigSignature(cfgFname, strHash);

		// before the push: once the commit is done, completeConfiguration()
		// can return and the service be deleted
		setHash(strHash);

		ConfigFileCommitter::instance().push(configCommit(cfgFname));
	}
	catch (std::runtime_error& e)
	{
		RsErr() << e.what();
		ConfigFileCommitter::instance().release(cfgFname);
		return false;
	}

	if(copyMs >= 0)
		RsInfo() << "Saved configuration file " << cfgFname << " in the background: "
		         << items.size() << " items, "
		         << static_cast<long>(copyMs) << " ms to copy them, "
		         << static_cast<long>(std::chrono::duration<double, std::milli>(
		                std::chrono::steady_clock::now() - t0 ).count())
		         << " ms to write";
	return true;
}


/**************************** CONFIGURATION CLASSES ********************/

p3GeneralConfig::p3GeneralConfig()
	:p3Config()
{
	return;
}

		// General Configuration System
std::string     p3GeneralConfig::getSetting(const std::string &opt)
{
#ifdef CONFIG_DEBUG
	std::cerr << "p3GeneralConfig::getSetting(" << opt << ")";
	std::cerr << std::endl;
#endif
	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/

	/* extract from config */
	std::map<std::string, std::string>::iterator it;
	if (settings.end() == (it = settings.find(opt)))
	{
		std::string nullstring;
		return nullstring;
	}
	return it->second;
}

void            p3GeneralConfig::setSetting(const std::string &opt, const std::string &val)
{
#ifdef CONFIG_DEBUG
	std::cerr << "p3GeneralConfig::setSetting(" << opt << " = " << val << ")";
	std::cerr << std::endl;
#endif
	{
		RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/

		/* extract from config */
		std::map<std::string, std::string>::iterator it;
		if (settings.end() != (it = settings.find(opt)))
		{
			if (it->second == val)
			{
				/* no change */
				return;
			}
		}

		settings[opt] = val;
	}
	/* outside mutex */
	IndicateConfigChanged();

	return;
}

RsSerialiser *p3GeneralConfig::setupSerialiser()
{
	RsSerialiser *rss = new RsSerialiser();
	rss->addSerialType(new RsGeneralConfigSerialiser());
	return rss;
}

bool p3GeneralConfig::saveList(bool &cleanup, std::list<RsItem *>& savelist)
{
	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/

#ifdef CONFIG_DEBUG
	std::cerr << "p3GeneralConfig::saveList() KV sets: " << settings.size();
	std::cerr << std::endl;
#endif

	cleanup = true;


	RsConfigKeyValueSet *item = new RsConfigKeyValueSet();
	std::map<std::string, std::string>::iterator it;
	for(it = settings.begin(); it != settings.end(); ++it)
	{
		RsTlvKeyValue kv;
		kv.key = it->first;
		kv.value = it->second;
		item->tlvkvs.pairs.push_back(kv);

		/* make sure we don't overload it */
		if (item->tlvkvs.TlvSize() > 4000)
		{
			savelist.push_back(item);
			item = new RsConfigKeyValueSet();
		}
	}

	if (item->tlvkvs.pairs.size() > 0)
	{
		savelist.push_back(item);
	} else
		delete item;

	return true;
}


bool    p3GeneralConfig::loadList(std::list<RsItem *>& load)
{
#ifdef CONFIG_DEBUG
	std::cerr << "p3GeneralConfig::loadList() count: " << load.size();
	std::cerr << std::endl;
#endif

	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/

	/* add into settings */
	RsConfigKeyValueSet *item = NULL;
	std::list<RsItem *>::iterator it;
	std::list<RsTlvKeyValue>::iterator kit;

	for(it = load.begin(); it != load.end();)
	{
		item = dynamic_cast<RsConfigKeyValueSet *>(*it);
		if (item)
		{
			for(kit = item->tlvkvs.pairs.begin();
				kit != item->tlvkvs.pairs.end(); ++kit)
			{
				settings[kit->key] = kit->value;
			}
		}

		/* cleanup */
		delete (*it);
		it = load.erase(it);
	}

	return true;
}


/**** MUTEX NOTE:
 * have protected all, but think that
 * only the Indication and hash really need it
 */

pqiConfig::pqiConfig()
    : cfgMtx("pqiConfig")
{
}

pqiConfig::~pqiConfig()
{
}

const std::string& pqiConfig::Filename()
{
	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/
	return filename;
}

const RsFileHash& pqiConfig::Hash()
{
	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/
	return hash;
}

void	pqiConfig::IndicateConfigChanged(RsConfigMgr::CheckPriority t)
{
	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/
    ConfInd.IndicateChanged(uint8_t(t));
}

bool	pqiConfig::HasConfigChanged(RsConfigMgr::CheckPriority t)
{
	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/
    return  ConfInd.Changed(uint8_t(t));
}
bool	pqiConfig::resetChanges()
{
    RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/
    ConfInd.Reset();
    return true;
}

void    pqiConfig::setFilename(const std::string& name)
{
	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/
	filename = name;
}

void	pqiConfig::setHash(const RsFileHash& h)
{
	RsStackMutex stack(cfgMtx); /***** LOCK STACK MUTEX ****/
	hash = h;
}

