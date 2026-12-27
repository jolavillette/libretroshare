/*******************************************************************************
 * libretroshare/src/pgp: pgphandler.cc                                        *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2018 Cyril Soler <csoler@users.sourceforge.net>                   *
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
#include <stdexcept>
#include <sstream>
#include <iostream>
#include <iomanip>
#include <stdlib.h>
#include <stdio.h>
#include <memory>
#include <string.h>
#include <sys/stat.h>
#include <chrono>

#include "pgphandler.h"
#include "retroshare/rsiface.h"		// For rsicontrol.
#include "retroshare/rspeers.h"		// For rsicontrol.
#include "util/rsdir.h"
#include "util/rsdiscspace.h"
#include "util/rsmemory.h"
#include "pgp/pgpkeyutil.h"
#include "util/largefile_retrocompat.hpp"

#ifdef WINDOWS_SYS
#include <io.h>
#include "util/rsstring.h"
#include "util/rswin.h"
#endif

static const uint32_t PGP_CERTIFICATE_LIMIT_MAX_NAME_SIZE   = 64 ;
static const uint32_t PGP_CERTIFICATE_LIMIT_MAX_EMAIL_SIZE  = 64 ;
static const uint32_t PGP_CERTIFICATE_LIMIT_MAX_PASSWD_SIZE = 1024 ;

//#define DEBUG_PGPHANDLER 1
//#define PGPHANDLER_DSA_SUPPORT

// PGP-SYNC probe: a line when syncDatabase() holds the keyring mutex this long, or writes this long after it.
static const long PGP_SYNC_PROBE_HELD_MS  = 300 ;
static const long PGP_SYNC_PROBE_WRITE_MS = 1000 ;

static long pgpSyncProbeMs(std::chrono::steady_clock::time_point from, std::chrono::steady_clock::time_point to)
{
    return (long)std::chrono::duration_cast<std::chrono::milliseconds>(to - from).count() ;
}

PassphraseCallback PGPHandler::_passphrase_callback = NULL ;

void PGPHandler::setPassphraseCallback(PassphraseCallback cb)
{
	_passphrase_callback = cb ;
}

PGPHandler::PGPHandler(const std::string& pubring, const std::string& secring,const std::string& trustdb,const std::string& pgp_lock_filename)
	: pgphandlerMtx(std::string("PGPHandler")), 
	_pubring_path(pubring),
	_secring_path(secring),
	_trustdb_path(trustdb),
	_pgp_lock_filename(pgp_lock_filename),
	_trustdb_changed(false),
	_pubring_changed(false),
    _pubring_last_update_time(time(NULL)),
    _trustdb_last_update_time(0)
{
}

PGPHandler::~PGPHandler()
{
}

bool PGPHandler::printKeys() const
{
#ifdef DEBUG_PGPHANDLER
    RsErr() << "Printing details of all " << std::dec << _public_keyring_map.size() << " keys: " ;
#endif

	for(std::map<RsPgpId,PGPCertificateInfo>::const_iterator it(_public_keyring_map.begin()); it != _public_keyring_map.end(); ++it)
	{
        RsErr() << "PGP Key: " << it->first.toStdString() ;

        RsErr() << "\tName          : " <<  it->second._name ;
        RsErr() << "\tEmail         : " <<  it->second._email ;
        RsErr() << "\tOwnSign       : " << (it->second._flags & PGPCertificateInfo::PGP_CERTIFICATE_FLAG_HAS_OWN_SIGNATURE) ;
        RsErr() << "\tAccept Connect: " << (it->second._flags & PGPCertificateInfo::PGP_CERTIFICATE_FLAG_ACCEPT_CONNEXION) ;
        RsErr() << "\ttrustLvl      : " <<  it->second._trustLvl ;
        RsErr() << "\tvalidLvl      : " <<  it->second._validLvl ;
        RsErr() << "\tUse time stamp: " <<  it->second._time_stamp ;
        RsErr() << "\tfingerprint   : " <<  it->second._fpr.toStdString() ;
        RsErr() << "\tSigners       : " << it->second.signers.size() ;

		std::set<RsPgpId>::const_iterator sit;
		for(sit = it->second.signers.begin(); sit != it->second.signers.end(); ++sit)
		{
            RsErr() << "\t\tSigner ID:" << (*sit).toStdString() << ", Name: " ;
			const PGPCertificateInfo *info = PGPHandler::getCertificateInfo(*sit) ;

			if(info != NULL)
                RsErr() << info->_name ;

            RsErr() << std::endl ;
		}
	}
	return true ;
}

const PGPCertificateInfo *PGPHandler::getCertificateInfo(const RsPgpId& id) const
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

	std::map<RsPgpId,PGPCertificateInfo>::const_iterator it( _public_keyring_map.find(id) ) ;

	if(it != _public_keyring_map.end())
		return &it->second;
	else
		return NULL ;
}

void PGPHandler::updateOwnSignatureFlag(const RsPgpId& own_id) 
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    if(_public_keyring_map.find(own_id)==_public_keyring_map.end())
    {
        RsErr() << __func__ << ": key with id=" << own_id.toStdString() << " not in keyring." ;
        // return now, because the following operation would add an entry to _public_keyring_map
        return;
    }

	PGPCertificateInfo& own_cert(_public_keyring_map[ own_id ]) ;

	for(std::map<RsPgpId,PGPCertificateInfo>::iterator it=_public_keyring_map.begin();it!=_public_keyring_map.end();++it)
		locked_updateOwnSignatureFlag(it->second,it->first,own_cert,own_id) ;
}
void PGPHandler::updateOwnSignatureFlag(const RsPgpId& cert_id,const RsPgpId& own_id)
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

	std::map<RsPgpId,PGPCertificateInfo>::iterator it( _public_keyring_map.find(cert_id) ) ;

	if(it == _public_keyring_map.end())
	{
        RsErr() << "updateOwnSignatureFlag: Cannot get certificate for string " << cert_id.toStdString() << ". This is probably a bug." ;
		return ;
	}

	PGPCertificateInfo& cert( it->second );

	PGPCertificateInfo& own_cert(_public_keyring_map[ own_id ]) ;

	locked_updateOwnSignatureFlag(cert,cert_id,own_cert,own_id) ;
}
void PGPHandler::locked_updateOwnSignatureFlag(PGPCertificateInfo& cert,const RsPgpId& cert_id,PGPCertificateInfo& own_cert,const RsPgpId& own_id_str)
{
	if(cert.signers.find(own_id_str) != cert.signers.end())
		cert._flags |= PGPCertificateInfo::PGP_CERTIFICATE_FLAG_HAS_OWN_SIGNATURE ;
	else
		cert._flags &= ~PGPCertificateInfo::PGP_CERTIFICATE_FLAG_HAS_OWN_SIGNATURE ;

	if(own_cert.signers.find( cert_id ) != own_cert.signers.end())
		cert._flags |= PGPCertificateInfo::PGP_CERTIFICATE_FLAG_HAS_SIGNED_ME ;
	else
		cert._flags &= ~PGPCertificateInfo::PGP_CERTIFICATE_FLAG_HAS_SIGNED_ME ;
}

/*static*/ RsPgpId PGPHandler::pgpIdFromFingerprint(const RsPgpFingerprint& f)
{
	return RsPgpId::fromBufferUnsafe(
	            f.toByteArray() +
	            RsPgpFingerprint::SIZE_IN_BYTES - RsPgpId::SIZE_IN_BYTES );
}

void PGPHandler::setAcceptConnexion(const RsPgpId& id,bool b)
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

	std::map<RsPgpId,PGPCertificateInfo>::iterator res = _public_keyring_map.find(id) ;

	if(res != _public_keyring_map.end())
	{
		if(b)
			res->second._flags |= PGPCertificateInfo::PGP_CERTIFICATE_FLAG_ACCEPT_CONNEXION ;
		else
			res->second._flags &= ~PGPCertificateInfo::PGP_CERTIFICATE_FLAG_ACCEPT_CONNEXION ;
	}
}

bool PGPHandler::getGPGFilteredList(std::list<RsPgpId>& list,bool (*filter)(const PGPCertificateInfo&)) const
{
	RsStackMutex mtx(pgphandlerMtx) ;	// lock access to PGP directory.
	list.clear() ;

	for(std::map<RsPgpId,PGPCertificateInfo>::const_iterator it(_public_keyring_map.begin());it!=_public_keyring_map.end();++it)
		if( filter == NULL || (*filter)(it->second) )
			list.push_back(RsPgpId(it->first)) ;

	return true ;
}

bool PGPHandler::LoadCertificateFromBinaryData(const unsigned char *data,uint32_t data_len,RsPgpId& id,std::string& error_string)
{
    return LoadCertificate(data,data_len,false,id,error_string);
}

bool PGPHandler::LoadCertificateFromString(const std::string& pgp_cert,RsPgpId& id,std::string& error_string)
{
    return LoadCertificate((unsigned char*)(pgp_cert.c_str()),pgp_cert.length(),true,id,error_string);
}


bool PGPHandler::availableGPGCertificatesWithPrivateKeys(std::list<RsPgpId>& ids)
{
    RsStackMutex mtx(pgphandlerMtx) ;	// lock access to PGP memory structures.

    ids.clear();

    for(auto it:_secret_keyring_map)
        ids.push_back(it.first);

    return !ids.empty();
}


bool PGPHandler::isPgpPubKeyAvailable(const RsPgpId &id)
{ return _public_keyring_map.find(id) != _public_keyring_map.end(); }

bool PGPHandler::isGPGId(const RsPgpId &id)
{
	return _public_keyring_map.find(id) != _public_keyring_map.end() ;
}

bool PGPHandler::isGPGSigned(const RsPgpId &id)
{
	std::map<RsPgpId,PGPCertificateInfo>::const_iterator res = _public_keyring_map.find(id) ;
	return res != _public_keyring_map.end() && (res->second._flags & PGPCertificateInfo::PGP_CERTIFICATE_FLAG_HAS_OWN_SIGNATURE) ;
}

bool PGPHandler::isGPGAccepted(const RsPgpId &id)
{
	std::map<RsPgpId,PGPCertificateInfo>::const_iterator res = _public_keyring_map.find(id) ;
	return (res != _public_keyring_map.end()) && (res->second._flags & PGPCertificateInfo::PGP_CERTIFICATE_FLAG_ACCEPT_CONNEXION) ;
}

bool PGPHandler::parseSignature(unsigned char *sign, unsigned int signlen,RsPgpId& issuer_id) 
{
	PGPSignatureInfo info ;
    
    if(!PGPKeyManagement::parseSignature(sign,signlen,info))
        return false ;
    
    unsigned char bytes[8] ;
    for(int i=0;i<8;++i)
    {
        bytes[7-i] = info.issuer & 0xff ;
        info.issuer >>= 8 ;
    }
    issuer_id = RsPgpId(bytes) ;
    
    return true ;     
}

bool PGPHandler::privateTrustCertificate(const RsPgpId& id,int trustlvl)
{
	if(trustlvl < 0 || trustlvl >= 6 || trustlvl == 1)
	{
        RsErr() << "Invalid trust level " << trustlvl << " passed to privateTrustCertificate." ;
		return false ;
	}

	std::map<RsPgpId,PGPCertificateInfo>::iterator it = _public_keyring_map.find(id);

	if(it == _public_keyring_map.end())
	{
        RsErr() << "(EE) Key id " << id.toStdString() << " not in the keyring. Can't setup trust level." ;
		return false ;
	}

	if( (int)it->second._trustLvl != trustlvl )
		_trustdb_changed = true ;

	it->second._trustLvl = trustlvl ;

	return true ;
}

struct PrivateTrustPacket
{
	/// pgp id in unsigned char format.
	unsigned char user_id[RsPgpId::SIZE_IN_BYTES];
	uint8_t trust_level ;						// trust level. From 0 to 6.
	uint32_t time_stamp ;						// last time the cert was ever used, in seconds since the epoch. 0 means not initialized.
};

void PGPHandler::locked_readPrivateTrustDatabase()
{
	if(locked_readPrivateTrustFile(_trustdb_path) > 0)
		return;

	// Nothing usable in the file. When it is missing (a stop between the two
	// renames of replaceFileKeepingBackup()) or not empty (zeros left by a
	// hard stop of the machine), the backup is read instead.
	uint64_t size = 0;
	if(RsDirUtil::checkFile(_trustdb_path, size) && size == 0)
		return;

	const std::string bak = _trustdb_path + ".bak";

	if(!RsDirUtil::fileExists(bak) || locked_readPrivateTrustFile(bak) <= 0)
		return;

	RsWarn() << "PGPHandler: trust database " << _trustdb_path << " unreadable, its backup was loaded";

	if(!restoreFromBackup(_trustdb_path))
		RsErr() << "PGPHandler: could not copy " << bak << " over " << _trustdb_path;
}

// Returns the number of trust packets applied, -1 when the file is missing.
int PGPHandler::locked_readPrivateTrustFile(const std::string& path)
{
	FILE *fdb = RsDirUtil::rs_fopen(path.c_str(),"rb") ;
#ifdef DEBUG_PGPHANDLER
    RsErr() << "PGPHandler:  Reading private trust database." ;
#endif

	if(fdb == NULL)
	{
        RsErr() << "  private trust database not found. No trust info loaded." << std::endl ;
		return -1 ;
	}
	std::map<RsPgpId,PGPCertificateInfo>::iterator it ;
	PrivateTrustPacket trustpacket;
	int n_packets = 0 ;

	while(fread((void*)&trustpacket,sizeof(PrivateTrustPacket),1,fdb) == 1)
	{
		it = _public_keyring_map.find(RsPgpId(trustpacket.user_id)) ;

		if(it == _public_keyring_map.end())
		{
            RsErr() << "  (WW) Trust packet found for unknown key id " << RsPgpId(trustpacket.user_id).toStdString() ;
			continue ;
		}
		if(trustpacket.trust_level > 6)
		{
            RsErr() << "  (WW) Trust packet found with unexpected trust level " << trustpacket.trust_level ;
			continue ;
		}
		
		++n_packets ;
		it->second._trustLvl = trustpacket.trust_level ;

		if(trustpacket.time_stamp > it->second._time_stamp)	// only update time stamp if the loaded time stamp is newer
		   it->second._time_stamp = trustpacket.time_stamp ;
	}

	fclose(fdb) ;

    RsErr() << "PGPHandler: Successfully read " << n_packets << " trust packets." ;
	return n_packets ;
}

bool PGPHandler::locked_writePrivateTrustDatabase()
{
	std::string data ;
	locked_serialiseTrustDatabase(data) ;

	return writeTrustDatabaseFile(data) ;
}

void PGPHandler::locked_serialiseTrustDatabase(std::string& data) const
{
	PrivateTrustPacket trustpacket ;
	/* Clear PrivateTrustPacket struct to suppress valgrind warnings due to the compiler extra padding*/
	memset(&trustpacket, 0, sizeof(PrivateTrustPacket));

	data.clear() ;
	data.reserve(_public_keyring_map.size() * sizeof(PrivateTrustPacket)) ;

	for( std::map<RsPgpId,PGPCertificateInfo>::const_iterator it =
	     _public_keyring_map.begin(); it!=_public_keyring_map.end(); ++it )
	{
		memcpy( trustpacket.user_id,
		        it->first.toByteArray(),
		        RsPgpId::SIZE_IN_BYTES );
		trustpacket.trust_level = it->second._trustLvl ;
		trustpacket.time_stamp = it->second._time_stamp ;

		data.append(reinterpret_cast<const char*>(&trustpacket),sizeof(PrivateTrustPacket)) ;
	}
}

bool PGPHandler::writeTrustDatabaseFile(const std::string& data) const
{
	FILE *fdb = RsDirUtil::rs_fopen((_trustdb_path+".tmp").c_str(),"wb") ;

	if(fdb == NULL)
	{
        RsErr() << "  (EE) Can't open private trust database file " << _trustdb_path << " for write. Giving up!" << std::endl ;
		return false;
	}

	bool ok = (fwrite(data.data(),1,data.size(),fdb) == data.size()) ;

	if(fclose(fdb) != 0)
		ok = false ;

	if(!ok)
	{
        RsErr() << "  (EE) Cannot write to trust database " << _trustdb_path << ". Disc full, or quota exceeded ? Leaving database untouched." ;
		return false;
	}

	if(!replaceFileKeepingBackup(_trustdb_path+".tmp",_trustdb_path))
	{
        RsErr() << "  (EE) Cannot move temp file " << _trustdb_path+".tmp" << ". Bad write permissions?" ;
		return false ;
	}
	else
		return true ;
}

static bool pgpFileModificationTime(const std::string& path,rstime_t& time)
{
    struct stat64 buf ;
#ifdef WINDOWS_SYS
    std::wstring wfullname;
    librs::util::ConvertUtf8ToUtf16(path, wfullname);
    if(-1 == _wstati64(wfullname.c_str(), &buf))
#else
    if(-1 == stat64(path.c_str(), &buf))
#endif
        return false ;

    time = buf.st_mtime ;
    return true ;
}

bool PGPHandler::fileModificationTime(const std::string& path,rstime_t& time)
{
    return pgpFileModificationTime(path,time) ;
}

// True when the file was modified after time, or cannot be read: the caller then syncs as usual.
static bool pgpFileModifiedAfter(const std::string& path, rstime_t time)
{
    rstime_t file_time = 0 ;

    return !pgpFileModificationTime(path,file_time) || time < file_time ;
}

bool PGPHandler::locked_syncNeeded() const
{
    return _pubring_changed || _trustdb_changed || locked_hasNewKeys()
            || pgpFileModifiedAfter(_pubring_path,_pubring_last_update_time)
            || pgpFileModifiedAfter(_trustdb_path,_trustdb_last_update_time) ;
}

bool PGPHandler::locked_syncTrustDatabase(std::string *deferred_trustdb, bool *deferred_write)
{
	if(deferred_write != nullptr)
		*deferred_write = false ;

	struct stat64 buf ;
#ifdef WINDOWS_SYS
	std::wstring wfullname;
	librs::util::ConvertUtf8ToUtf16(_trustdb_path, wfullname);
	if(-1 == _wstati64(wfullname.c_str(), &buf))
#else
    if(-1 == stat64(_trustdb_path.c_str(), &buf))
#endif
    {
        RsErr() << "PGPHandler::syncDatabase(): can't stat file " << _trustdb_path << ". Will force write it." ;
        _trustdb_changed = true ;	// we force write of trust database if it does not exist.
        buf.st_mtime = 0;
    }

	if(_trustdb_last_update_time < buf.st_mtime)
	{
        RsErr() << "Detected change on disk of trust database. " << std::endl ;

		locked_readPrivateTrustDatabase();
		_trustdb_last_update_time = time(NULL) ;
	}

	if(_trustdb_changed)
	{
		if(deferred_trustdb != nullptr && deferred_write != nullptr)
		{
			// The caller writes the file without the mutex, and sets _trustdb_last_update_time when it is done.
			locked_serialiseTrustDatabase(*deferred_trustdb) ;
			*deferred_write = true ;
			_trustdb_changed = false ;
			return true ;
		}
#ifdef DEBUG_PGPHANDLER
        RsDbg() << "Local changes in trust database. Writing to disk..." ;
#endif
		if(!locked_writePrivateTrustDatabase())
            RsErr() << "Cannot write trust database. Disk full? Disk quota exceeded?" ;
		else
		{
#ifdef DEBUG_PGPHANDLER
            RsDbg() << "Done." ;
#endif
			_trustdb_last_update_time = time(NULL) ;
			_trustdb_changed = false ;
		}
	}
	return true ;
}

bool PGPHandler::replaceFileKeepingBackup(const std::string& tmp_file,const std::string& file)
{
	// A rename can reach the disk before the data of the file it names: after
	// a hard stop of the machine the file would hold only zeros.
	if(!RsDirUtil::syncFileToDisk(tmp_file))
		RsWarn() << "PGPHandler: could not flush " << tmp_file << " to the disk";

	if(RsDirUtil::fileExists(file) && !RsDirUtil::renameFile(file,file+".bak"))
		return false;

	return RsDirUtil::renameFile(tmp_file,file);
}

bool PGPHandler::restoreFromBackup(const std::string& file)
{
	const std::string tmp_file = file + ".tmp";

	if(!RsDirUtil::copyFile(file+".bak",tmp_file))
		return false;

	if(!RsDirUtil::syncFileToDisk(tmp_file))
		RsWarn() << "PGPHandler: could not flush " << tmp_file << " to the disk";

	// the file that could not be read is dropped, the backup stays as it is
	return RsDirUtil::renameFile(tmp_file,file);
}

bool PGPHandler::syncDatabase()
{
    // A keyring that needs saving is serialised under pgphandlerMtx, and the file is written after the mutex
    // is released: the write of a keyring of several megabytes took more than a second, during which every
    // reader of the keyring waited, the GUI thread among them.
    //
    // The trust database is written the same way: serialised under the mutex, the file written after (on
    // Windows the write and its rename took up to 2.25 s at the first sync after a start).
    //
    // The lock of the PGP directory is taken under the mutex, as everywhere else, and kept until the files are
    // written: the other functions that sync the keyring take it too, so none of them can run in between.
    //
    // Most syncs have nothing to read from disk nor to write: then neither the directory lock nor the free
    // space are asked for. Taking the lock creates and truncates the lock file, which waited 460 ms under the
    // mutex on a busy disk.
    //
    // A public keyring changed on disk, written by another process that uses the same PGP directory, is read
    // and parsed before, without the mutex: read under it, a keyring of thousands of keys held it 8.7 s while
    // every reader of the keyring waited. Under the mutex only its new and changed keys are then imported.
    rstime_t pubring_file_time = 0 ;
    bool pubring_changed_on_disk = false ;
    {
        RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

        if(!locked_syncNeeded())
            return true ;

        pubring_changed_on_disk = fileModificationTime(_pubring_path,pubring_file_time)
                                  && _pubring_last_update_time < pubring_file_time ;
    }

    if(pubring_changed_on_disk)
        preloadPublicKeyring(_pubring_path,pubring_file_time) ;

    std::unique_ptr<RsStackFileLock> flck ;
    std::string keyring_data ;
    bool append_to_keyring = false ;	// keyring_data is the new keys only, to add at the end of the file
    std::string trustdb_data ;
    bool write_trustdb = false ;

    // The free space is asked before taking the mutex too: the system can take seconds to answer when the
    // disk has to wake up first.
    const auto t_start = std::chrono::steady_clock::now() ;
    const bool disc_space_ok = RsDiscSpace::checkForDiscSpace(RS_PGP_DIRECTORY) ;
    const auto t_disc = std::chrono::steady_clock::now() ;

    long probe_wait_ms = 0, probe_flock_ms = 0, probe_pubring_ms = 0, probe_trustdb_ms = 0, probe_held_ms = 0 ;
    long probe_stat_ms = 0, probe_reload_ms = 0, probe_serialise_ms = 0 ;

    {
        RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.
        const auto t_locked = std::chrono::steady_clock::now() ;
        flck.reset(new RsStackFileLock(_pgp_lock_filename)) ;	// lock access to PGP directory.
        const auto t_flock = std::chrono::steady_clock::now() ;

#ifdef DEBUG_PGPHANDLER
        RsErr() << "Sync-ing keyrings." ;
#endif
        locked_syncPublicKeyring(&keyring_data,&append_to_keyring,&disc_space_ok) ;
        //locked_syncSecretKeyring() ;
        const auto t_pubring = std::chrono::steady_clock::now() ;

        // Now sync the trust database as well.
        //
        locked_syncTrustDatabase(&trustdb_data,&write_trustdb) ;
        const auto t_trustdb = std::chrono::steady_clock::now() ;

        probe_wait_ms      = pgpSyncProbeMs(t_disc,t_locked) ;
        probe_flock_ms     = pgpSyncProbeMs(t_locked,t_flock) ;
        probe_pubring_ms   = pgpSyncProbeMs(t_flock,t_pubring) ;
        probe_trustdb_ms   = pgpSyncProbeMs(t_pubring,t_trustdb) ;
        probe_held_ms      = pgpSyncProbeMs(t_locked,t_trustdb) ;
        probe_stat_ms      = _probe_pubring_stat_ms ;
        probe_reload_ms    = _probe_pubring_reload_ms ;
        probe_serialise_ms = _probe_pubring_serialise_ms ;
    }
    const size_t probe_keyring_bytes = keyring_data.size() ;
    const bool probe_append = append_to_keyring ;
    const auto t_write_start = std::chrono::steady_clock::now() ;

    if(!keyring_data.empty())
    {
        // No mutex here: only the two atomic members are touched.

        std::string tmp_keyring_file = _pubring_path + ".tmp" ;
        bool ok = false ;
        std::string current_keyring ;

        // New keys only: the new file is the current one followed by them. It still goes through the tmp
        // file and a rename, so the keyring file is never seen half written.

        bool current_ok = true ;

        if(append_to_keyring)
        {
            current_ok = false ;
            FILE *in = RsDirUtil::rs_fopen(_pubring_path.c_str(),"rb") ;

            if(in != NULL)
            {
                char buf[65536] ;
                size_t n ;

                while((n = fread(buf,1,sizeof(buf),in)) > 0)
                    current_keyring.append(buf,n) ;

                current_ok = !ferror(in) && !current_keyring.empty() ;
                fclose(in) ;
            }
            if(!current_ok)
                RsErr() << "Cannot read public keyring file " << _pubring_path << " to add the new keys to it. The whole keyring will be saved at the next sync." ;
        }

        FILE *f = current_ok ? RsDirUtil::rs_fopen(tmp_keyring_file.c_str(),"wb") : NULL ;

        if(f != NULL)
        {
            ok =       (fwrite(current_keyring.data(),1,current_keyring.size(),f) == current_keyring.size())
                    && (fwrite(keyring_data.data(),1,keyring_data.size(),f) == keyring_data.size()) ;

            if(fclose(f) != 0)
                ok = false ;
        }

        if(!current_ok)
            ;	// reported above
        else if(!ok)
            RsErr() << "Cannot write public keyring tmp file. Disk full? Disk quota exceeded?" ;
        else if(!RsDirUtil::renameFile(tmp_keyring_file,_pubring_path))
        {
            RsErr() << "Cannot rename tmp pubring file " << tmp_keyring_file << " into actual pubring file " << _pubring_path << ". Check writing permissions?!?" ;
            ok = false ;
        }

        if(ok)
            _pubring_last_update_time = time(NULL) ;	// should we get this value from the disk instead??
        else
            _pubring_changed = true ;			// try again at the next sync
    }

    const auto t_keyring_written = std::chrono::steady_clock::now() ;

    if(write_trustdb)
    {
        // No mutex here either: the lock of the PGP directory is held, and the other functions take it under
        // the mutex. Waiting for the mutex now would block both threads for ever.
        const bool ok = writeTrustDatabaseFile(trustdb_data) ;

        if(ok)
            _trustdb_last_update_time = time(NULL) ;
        else
            _trustdb_changed = true ;		// try again at the next sync
    }

    const auto t_end = std::chrono::steady_clock::now() ;
    const long probe_keyring_write_ms = pgpSyncProbeMs(t_write_start,t_keyring_written) ;
    const long probe_trustdb_write_ms = pgpSyncProbeMs(t_keyring_written,t_end) ;

    if(probe_held_ms >= PGP_SYNC_PROBE_HELD_MS || probe_keyring_write_ms + probe_trustdb_write_ms >= PGP_SYNC_PROBE_WRITE_MS)
        RsWarn() << "PGP-SYNC: keyring mutex held " << probe_held_ms << " ms (waited " << probe_wait_ms << " ms for it, disc space "
                 << pgpSyncProbeMs(t_start,t_disc) << " ms before): directory lock " << probe_flock_ms
                 << " ms, public keyring " << probe_pubring_ms << " ms (stat " << probe_stat_ms << ", reload from disk " << probe_reload_ms
                 << ", serialise " << probe_serialise_ms << "; " << probe_keyring_bytes << " bytes to write, "
                 << (probe_keyring_bytes == 0 ? "nothing" : (probe_append ? "new keys only" : "whole keyring"))
                 << "), trust database " << probe_trustdb_ms << " ms (" << (write_trustdb ? "written" : "unchanged")
                 << "); after the mutex: keyring write " << probe_keyring_write_ms << " ms, trust database write " << probe_trustdb_write_ms << " ms" ;

#ifdef DEBUG_PGPHANDLER
    RsErr() << "Done. " ;
#endif
    return true ;
}

bool PGPHandler::locked_syncPublicKeyring(std::string *deferred_keyring,bool *deferred_append,const bool *disc_space_ok)
{
    if(deferred_append != nullptr)
        *deferred_append = false ;

    auto discSpaceOk = [disc_space_ok]() { return disc_space_ok != nullptr ? *disc_space_ok : RsDiscSpace::checkForDiscSpace(RS_PGP_DIRECTORY) ; } ;

    _probe_pubring_stat_ms = _probe_pubring_reload_ms = _probe_pubring_serialise_ms = 0 ;
    auto t_probe = std::chrono::steady_clock::now() ;

    struct stat64 buf ;
#ifdef WINDOWS_SYS
    std::wstring wfullname;
    librs::util::ConvertUtf8ToUtf16(_pubring_path, wfullname);
    if(-1 == _wstati64(wfullname.c_str(), &buf))
#else
    if(-1 == stat64(_pubring_path.c_str(), &buf))
#endif
    {
        // No file (a new profile writes none before it gets a friend's key):
        // it is written below from the keys in memory, if there are any.
        if(!_public_keyring_map.empty())
        {
            if(!_pubring_changed)
                RsInfo() << "PGPHandler::syncPublicKeyring(): no file " << _pubring_path << ". Writing it." ;
            _pubring_changed = true ;
        }
        buf.st_mtime = 0;
    }
    _probe_pubring_stat_ms = pgpSyncProbeMs(t_probe,std::chrono::steady_clock::now()) ;

    if(_pubring_last_update_time < buf.st_mtime)
    {
        RsErr() << "Detected change on disk of public keyring. Merging!" << std::endl ;

        t_probe = std::chrono::steady_clock::now() ;
        locked_updateKeyringFromDisk(false,_pubring_path) ;
        _pubring_last_update_time = buf.st_mtime ;
        _probe_pubring_reload_ms = pgpSyncProbeMs(t_probe,std::chrono::steady_clock::now()) ;
    }
    t_probe = std::chrono::steady_clock::now() ;

    // Only new keys since the last save: the caller adds them at the end of the file, the keyring is not
    // serialised whole. When this fails, the handler sets _pubring_changed and the keyring is saved below.

    if(!_pubring_changed && deferred_keyring != nullptr && deferred_append != nullptr && discSpaceOk())
    {
        const bool new_keys = locked_serialiseNewKeys(*deferred_keyring) && !deferred_keyring->empty() ;
        _probe_pubring_serialise_ms = pgpSyncProbeMs(t_probe,std::chrono::steady_clock::now()) ;

        if(new_keys)
        {
            *deferred_append = true ;
            return true ;
        }
        deferred_keyring->clear() ;
    }

    // Now check if the pubring was locally modified, which needs saving it again
    if(_pubring_changed && discSpaceOk())
    {
        t_probe = std::chrono::steady_clock::now() ;
        const bool whole = deferred_keyring != nullptr && locked_serialiseKeyring(false,*deferred_keyring) && !deferred_keyring->empty() ;
        _probe_pubring_serialise_ms += pgpSyncProbeMs(t_probe,std::chrono::steady_clock::now()) ;

        if(whole)
        {
            // The caller writes the file, and sets _pubring_last_update_time when it is done.
            _pubring_changed = false ;
            return true ;
        }
        if(deferred_keyring != nullptr)
            deferred_keyring->clear() ;

        std::string tmp_keyring_file = _pubring_path + ".tmp" ;

#ifdef DEBUG_PGPHANDLER
        RsErr() << "Local changes in public keyring. Writing to disk..." ;
#endif
        if(!locked_writeKeyringToDisk(false,tmp_keyring_file.c_str()))
        {
            RsErr() << "Cannot write public keyring tmp file. Disk full? Disk quota exceeded?" ;
            return false ;
        }
        if(!replaceFileKeepingBackup(tmp_keyring_file,_pubring_path))
        {
            RsErr() << "Cannot rename tmp pubring file " << tmp_keyring_file << " into actual pubring file " << _pubring_path << ". Check writing permissions?!?" ;
            return false ;
        }

#ifdef DEBUG_PGPHANDLER
        RsErr() << "Done." ;
#endif
        _pubring_last_update_time = time(NULL) ;	// should we get this value from the disk instead??
        _pubring_changed = false ;
    }
    return true ;
}

bool PGPHandler::extract_name_and_comment(const char *uid,std::string& name,std::string& comment,std::string& email)
{
    if(!uid)
    {
        RS_ERR("Missing uid! No valid string supplied");
        return false;
    }

    name ="";
    const std::string namestring(uid);

    uint32_t i=0;
    while(i < namestring.length() && namestring[i] != '(' && namestring[i] != '<') { name += namestring[i] ; ++i ;}

    // trim right spaces
    std::string::size_type found = name.find_last_not_of(' ');
    if (found != std::string::npos)
        name.erase(found + 1);
    else
        name.clear(); // all whitespace

    std::string& next = (namestring[i] == '(')?comment:email ;
    ++i ;
    next = "" ;
    while(i < namestring.length() && namestring[i] != ')' && namestring[i] != '>') { next += namestring[i] ; ++i ;}

    while(i < namestring.length() && namestring[i] != '(' && namestring[i] != '<') { next += namestring[i] ; ++i ;}

    if(i< namestring.length())
    {
        std::string& next2 = (namestring[i] == '(')?comment:email ;
        ++i ;
        next2 = "" ;
        while(i < namestring.length() && namestring[i] != ')' && namestring[i] != '>') { next2 += namestring[i] ; ++i ;}
    }

    return true;
}


