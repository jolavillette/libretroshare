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
#include <algorithm>
#include <sstream>
#include <iostream>
#include <iomanip>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#ifndef WINDOWS_SYS
#include <pthread.h>
#include <time.h>
#include <sys/resource.h>
#endif
#if defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "util/largefile_retrocompat.hpp"

#ifdef WINDOWS_SYS
#include <io.h>
#include "util/rsstring.h"
#include "util/rswin.h"
#endif

#include "util/rsdir.h"		
#include "util/rsprint.h"
#include "util/rsdiscspace.h"
#include "util/rsmemory.h"		
#include "pgp/pgpkeyutil.h"
#include "retroshare/rspeers.h"

#include "rnppgphandler.h"
#include "rnp/rnp_err.h"

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

static const uint32_t PGP_CERTIFICATE_LIMIT_MAX_NAME_SIZE   = 64 ;
static const uint32_t PGP_CERTIFICATE_LIMIT_MAX_EMAIL_SIZE  = 64 ;
static const uint32_t PGP_CERTIFICATE_LIMIT_MAX_PASSWD_SIZE = 1024 ;

#define RNP_IDENTIFIER_KEYID  "keyid"

//#define DEBUG_PGPHANDLER 1
//#define PGPHANDLER_DSA_SUPPORT

// When set, dumps the full parsed keyring at load time: one "type/Key id/fingerprint" line
// plus one "N signers" line per key. That is ~2 lines per key of pure inventory (thousands of
// lines with a large keyring) and hides no error, since key-parse failures throw. The
// "Loaded N public keys" summary is always printed regardless. Off by default.
//#define DEBUG_PGP_KEYRING_DUMP 1

#define DEBUG_RNP 1
#define NOT_IMPLEMENTED RsErr() << " function " << __PRETTY_FUNCTION__ << " Not implemented yet." << std::endl; assert(false); return false;

// Helper structs to auto-delete after leaving current scope.

template<class T,rnp_result_t(*destructor)(T*)>
class t_ScopeGuard
{
public:
    t_ScopeGuard(T *& out) : mOut(out)
    {
#ifdef DEBUG_RNP
//        RsErr() << "Creating RNP structure pointer " << (void*)&mOut << " value: " << (void*)mOut;
#endif
    }
    ~t_ScopeGuard()
    {
        if(mOut != nullptr)
        {
#ifdef DEBUG_RNP
//            RsErr() << "Autodeleting RNP structure pointer " << (void*)&mOut << " value: " << (void*)mOut;
#endif
            destructor(mOut);
        }
    }
    T *& mOut;
};

rnp_result_t myBufferClean(char *s) { rnp_buffer_destroy(s); return RNP_SUCCESS; }

typedef t_ScopeGuard<rnp_output_st,          &rnp_output_destroy   >        rnp_output_autodelete;
typedef t_ScopeGuard<rnp_input_st,           &rnp_input_destroy    >        rnp_input_autodelete;
typedef t_ScopeGuard<rnp_op_verify_st,       &rnp_op_verify_destroy>        rnp_op_verify_autodelete;
typedef t_ScopeGuard<char            ,       &myBufferClean>                rnp_buffer_autodelete;
typedef t_ScopeGuard<rnp_key_handle_st,      &rnp_key_handle_destroy>       rnp_key_handle_autodelete;
typedef t_ScopeGuard<rnp_uid_handle_st,      &rnp_uid_handle_destroy>       rnp_uid_handle_autodelete;
typedef t_ScopeGuard<rnp_op_sign_st,         &rnp_op_sign_destroy>          rnp_op_sign_autodelete;
typedef t_ScopeGuard<rnp_op_encrypt_st,      &rnp_op_encrypt_destroy>       rnp_op_encrypt_autodelete;
typedef t_ScopeGuard<rnp_signature_handle_st,&rnp_signature_handle_destroy> rnp_signature_handle_autodelete;
typedef t_ScopeGuard<rnp_op_generate_st     ,&rnp_op_generate_destroy>      rnp_op_generate_autodelete;
typedef t_ScopeGuard<rnp_ffi_st             ,&rnp_ffi_destroy>              rnp_ffi_autodelete;

#define RNP_INPUT_STRUCT(name)               rnp_input_t             name=nullptr; rnp_input_autodelete             name ## tmp_destructor(name);
#define RNP_OUTPUT_STRUCT(name)              rnp_output_t            name=nullptr; rnp_output_autodelete            name ## tmp_destructor(name);
#define RNP_OP_VERIFY_STRUCT(name)           rnp_op_verify_t         name=nullptr; rnp_op_verify_autodelete         name ## tmp_destructor(name);
#define RNP_KEY_HANDLE_STRUCT(name)          rnp_key_handle_t        name=nullptr; rnp_key_handle_autodelete        name ## tmp_destructor(name);
#define RNP_UID_HANDLE_STRUCT(name)          rnp_uid_handle_t        name=nullptr; rnp_uid_handle_autodelete        name ## tmp_destructor(name);
#define RNP_OP_SIGN_STRUCT(name)             rnp_op_sign_t           name=nullptr; rnp_op_sign_autodelete           name ## tmp_destructor(name);
#define RNP_OP_ENCRYPT_STRUCT(name)          rnp_op_encrypt_t        name=nullptr; rnp_op_encrypt_autodelete        name ## tmp_destructor(name);
#define RNP_SIGNATURE_HANDLE_STRUCT(name)    rnp_signature_handle_t  name=nullptr; rnp_signature_handle_autodelete  name ## tmp_destructor(name);
#define RNP_OP_GENERATE_STRUCT(name)         rnp_op_generate_t       name=nullptr; rnp_op_generate_autodelete       name ## tmp_destructor(name);
#define RNP_FFI_STRUCT(name)                 rnp_ffi_t               name=nullptr; rnp_ffi_autodelete               name ## tmp_destructor(name);
#define RNP_BUFFER_STRUCT(name)              char            *       name=nullptr; rnp_buffer_autodelete            name ## tmp_destructor(name);

// The following one misses a fnction to delete the pointer (problem in RNP lib???)

#define RNP_OP_VERIFY_SIGNATURE_STRUCT(name) rnp_op_verify_signature_t name=nullptr;

// Looks a key up by its id. RNP reads the all-zero key id as the wildcard id of a hidden recipient
// and returns the first key of the keyring for it, so a null RsPgpId would silently stand for
// another key (exported, encrypted to, signed, removed). Every lookup by RsPgpId goes through here,
// and a null id finds nothing. Also returns false when RNP succeeds without finding the key.

static bool locateKeyById(rnp_ffi_t ffi, const RsPgpId& id, rnp_key_handle_t *key_handle)
{
    *key_handle = nullptr;

    if(id.isNull())
        return false;

    return rnp_locate_key(ffi, RNP_IDENTIFIER_KEYID, id.toStdString().c_str(), key_handle) == RNP_SUCCESS
            && *key_handle != nullptr;
}

// This overrides SHA1 security rules, so that certs signed with sha1 alg are still accepted as friends and profiles signed with sha1 still load.

#ifdef V07_NON_BACKWARD_COMPATIBLE_CHANGE_005
#define FFI_CREATE(ffi) \
    rnp_ffi_create(&ffi,RNP_KEYSTORE_GPG,RNP_KEYSTORE_GPG);
#else
#define FFI_CREATE(ffi) \
    rnp_ffi_create(&ffi,RNP_KEYSTORE_GPG,RNP_KEYSTORE_GPG);\
    rnp_add_security_rule(ffi,RNP_FEATURE_HASH_ALG,"SHA1",RNP_SECURITY_OVERRIDE,0,RNP_SECURITY_DEFAULT);
#endif

// Implementation of RNP pgp handler.

RNPPGPHandler::RNPPGPHandler(const std::string& pubring, const std::string& secring,const std::string& trustdb,const std::string& pgp_lock_filename)
    : PGPHandler(pubring,secring,trustdb,pgp_lock_filename)
{
    RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    RsInfo() << "Using RNP lib version " << rnp_version_string() ;
    RsInfo() << "RNP-PGPHandler: Initing pgp keyrings";

    FFI_CREATE(mRnpFfi);

    // Check that the file exists. If not, create a void keyring.

    bool pubring_exist = RsDirUtil::fileExists(pubring);
    bool secring_exist = RsDirUtil::fileExists(secring);

    // Read public and secret keyrings from supplied files.
    //
    if(pubring_exist || RsDirUtil::fileExists(pubring + ".bak"))
    {
        if(!locked_importKeyring(pubring, RNP_LOAD_SAVE_PUBLIC_KEYS))
            throw std::runtime_error("RNPPGPHandler::RNPPGPHandler(): cannot read public keyring. File access error.") ;
    }
    else
        RsInfo() << "  pubring file: " << pubring << " not found. Creating an empty one";

    if(secring_exist || RsDirUtil::fileExists(secring + ".bak"))
    {
        if(!locked_importKeyring(secring, RNP_LOAD_SAVE_SECRET_KEYS))
            throw std::runtime_error("RNPPGPHandler::RNPPGPHandler(): cannot read secret keyring. File access error.") ;
    }
    else
        RsInfo() << "  secring file: " << secring << " not found. Creating an empty one";


    size_t pub_count;
    size_t sec_count;
    rnp_get_public_key_count(mRnpFfi,&pub_count);
    rnp_get_secret_key_count(mRnpFfi,&sec_count);

    RsInfo() << "Loaded " << pub_count << " public keys, and " << sec_count << " secret keys." ;

    {
        rnp_identifier_iterator_t it;
        rnp_identifier_iterator_create(mRnpFfi,&it,RNP_IDENTIFIER_KEYID);
        const char *key_identifier = nullptr;

        while(RNP_SUCCESS == rnp_identifier_iterator_next(it,&key_identifier) && key_identifier!=nullptr)
        {
            RNP_KEY_HANDLE_STRUCT(key_handle);
            rnp_locate_key(mRnpFfi,RNP_IDENTIFIER_KEYID,key_identifier,&key_handle);

            initCertificateInfo(key_handle) ;
        }

        rnp_identifier_iterator_destroy(it);
    }

    // The trust levels and last use times of the keys are read with the keyrings: the keys have them from the start,
    // and the first sync does not take the file for a change on disk.
    locked_readPrivateTrustDatabase() ;
    _trustdb_last_update_time = time(NULL) ;

#ifdef TODO
        const ops_keydata_t *keydata ;
        int i=0 ;
        while( (keydata = ops_keyring_get_key_by_index(_pubring,i)) != NULL )
        {
            PGPCertificateInfo& cert(_public_keyring_map[ RsPgpId(keydata->key_id) ]) ;

            // Init all certificates.

            initCertificateInfo(cert,keydata,i) ;

            // Validate signatures.

            validateAndUpdateSignatures(cert,keydata) ;

            ++i ;
        }
        _pubring_last_update_time = time(NULL) ;

        RsInfo() << "  Pubring read successfully";

        if(secring_exist)
        {
            if(ops_false == ops_keyring_read_from_file(_secring, false, secring.c_str()))
            {
                RS_ERR("Cannot read secring. File seems corrupted");
                print_stacktrace();

                // We should not use exceptions they are terrible for embedded platforms
                throw std::runtime_error("OpenPGPSDKHandler::readKeyRing(): cannot read secring. File corrupted.") ;
            }
        }
        else
            RsInfo() << "  Secring file: " << pubring << " not found. Creating an empty one";

        i=0 ;
        while( (keydata = ops_keyring_get_key_by_index(_secring,i)) != NULL )
        {
            initCertificateInfo(_secret_keyring_map[ RsPgpId(keydata->key_id) ],keydata,i) ;
            ++i ;
        }
        _secring_last_update_time = time(NULL) ;

        RsInfo() << "  Secring read successfully";

        locked_readPrivateTrustDatabase() ;
        _trustdb_last_update_time = time(NULL) ;
#endif
    }

#ifdef TO_REMOVE
ops_keyring_t *OpenPGPSDKHandler::allocateOPSKeyring()
{
	ops_keyring_t *kr = (ops_keyring_t*)rs_malloc(sizeof(ops_keyring_t)) ;
    
    	if(kr == NULL)
            return NULL ;
        
	kr->nkeys = 0 ;
	kr->nkeys_allocated = 0 ;
	kr->keys = 0 ;

	return kr ;
}
#endif

void RNPPGPHandler::locked_timeStampKey(const RsPgpId& key_id)
{
    // Stamp only a key of the keyring. Callers pass ids that are not in it: the null id when a
    // signature is checked with no known key, a subkey id from the passphrase callback. Adding an
    // entry for them put a nameless key in the keyring list (and in the trust database).
    auto it = _public_keyring_map.find(key_id);

    if(it == _public_keyring_map.end())
        return;

    rstime_t now = time(nullptr);
    it->second._time_stamp = now;

    // Only flag the trust database for rewrite once per hour. This function is
    // called on every PGP key usage (e.g. VerifySignBin(), which runs on every
    // GXS identity validation and every connection). Flagging _trustdb_changed
    // on each call caused the whole private trust database (thousands of
    // packets) to be rewritten and re-read every few seconds. Updating the
    // in-memory usage timestamp on every call is cheap and stays; only the
    // on-disk sync is throttled. OpenPGPSDKHandler throttles the same way (see
    // openpgpsdkhandler.cc); the rnp port had dropped it.
    static rstime_t last_trustdb_update_because_of_stamp = 0;
    if(now > last_trustdb_update_because_of_stamp + 3600)
    {
        _trustdb_changed = true;
        last_trustdb_update_because_of_stamp = now;
    }
}

// The pass provider of the RNP context for one operation that needs a secret
// key, set under pgphandlerMtx for the time of that operation. It gives the
// passphrase asked before the mutex was taken (getCheckedPassphrase()) and
// never asks the user: asking can wait for a dialog on the GUI thread, which
// can itself need the PGP handler meanwhile.
class GivenPassphraseProvider
{
public:
    GivenPassphraseProvider(rnp_ffi_t ffi, RNPPGPHandler *handler, const std::string& passwd)
        : mFfi(ffi), mHandler(handler), mPasswd(passwd)
    {
        rnp_ffi_set_pass_provider(mFfi, &GivenPassphraseProvider::provide, this);
    }

    ~GivenPassphraseProvider()
    {
        rnp_ffi_set_pass_provider(mFfi, &GivenPassphraseProvider::none, nullptr);
    }

    GivenPassphraseProvider(const GivenPassphraseProvider&) = delete;
    GivenPassphraseProvider& operator=(const GivenPassphraseProvider&) = delete;

private:
    static bool provide(rnp_ffi_t /* ffi */, void *app_ctx, rnp_key_handle_t key,
                        const char *pgp_context, char buf[], size_t buf_len)
    {
        const GivenPassphraseProvider *self = static_cast<const GivenPassphraseProvider*>(app_ctx);

        RNP_BUFFER_STRUCT(key_id);
        rnp_key_get_keyid(key,&key_id);

        RsDbg() << "GetPassphrase callback called: keyid = " << (key_id ? key_id : "") << ", context = \"" << (pgp_context ? pgp_context : "") << "\"";

        if(key_id)
            self->mHandler->locked_timeStampKey(RsPgpId(key_id));

        if(self->mPasswd.length() >= buf_len)
        {
            RsErr() << "Passwd is too long (" << self->mPasswd.length() << " chars). Passwd buffer should be larger (only " << buf_len << ")." ;
            return false;
        }
        memcpy(buf,self->mPasswd.c_str(),self->mPasswd.length());
        buf[self->mPasswd.length()] = 0;

        return true;
    }

    // between two operations: no passphrase
    static bool none(rnp_ffi_t, void *, rnp_key_handle_t, const char *, char [], size_t)
    {
        return false;
    }

    rnp_ffi_t mFfi;
    RNPPGPHandler *mHandler;
    const std::string& mPasswd;
};

bool RNPPGPHandler::getCheckedPassphrase(const RsPgpId& id, std::string& passwd)
{
    passwd.clear();
    std::string uid_hint;

    {
        RS_STACK_MUTEX(pgphandlerMtx);

        RNP_KEY_HANDLE_STRUCT(key);
        bool have_secret = false;

        if(rnp_locate_key(mRnpFfi, "keyid", id.toStdString().c_str(), &key) != RNP_SUCCESS || !key
                || rnp_key_have_secret(key, &have_secret) != RNP_SUCCESS || !have_secret)
        {
            RsErr() << "No secret key " << id.toStdString() << ": passphrase not asked";
            return false;
        }

        bool is_protected = true;
        if(rnp_key_is_protected(key, &is_protected) == RNP_SUCCESS && !is_protected)
            return true;

        RNP_BUFFER_STRUCT(user_id);
        if(rnp_key_get_primary_uid(key, &user_id) == RNP_SUCCESS && user_id)
            uid_hint = user_id;
        uid_hint += " (" + id.toStdString() + ")";
    }

    for(int attempt = 0; attempt < 3; ++attempt)
    {
        // Without pgphandlerMtx: the callback can wait for the user.
        bool cancelled = false;
        passwd = PGPHandler::passphraseCallback()(NULL,"",uid_hint.c_str(),NULL,attempt > 0,&cancelled) ;

        if(cancelled)
        {
            passwd.clear();
            return false;
        }

        RS_STACK_MUTEX(pgphandlerMtx);

        RNP_KEY_HANDLE_STRUCT(key);
        if(rnp_locate_key(mRnpFfi, "keyid", id.toStdString().c_str(), &key) != RNP_SUCCESS || !key)
        {
            passwd.clear();
            return false;
        }

        if(rnp_key_unlock(key, passwd.c_str()) == RNP_SUCCESS)
        {
            rnp_key_lock(key);
            return true;
        }

        RsWarn() << "Wrong passphrase for key " << id.toStdString() << ", attempt " << attempt + 1 << " of 3";
    }

    passwd.clear();
    return false;
}

void RNPPGPHandler::initCertificateInfo(const rnp_key_handle_t& key_handle)
{
    // Parse certificate name
    //

    RNP_BUFFER_STRUCT(key_fprint);
    RNP_BUFFER_STRUCT(key_uid);
    RNP_BUFFER_STRUCT(key_id);
    RNP_BUFFER_STRUCT(key_alg);
    uint32_t key_bits = 0;

    rnp_key_get_fprint(key_handle, &key_fprint);
    rnp_key_get_primary_uid(key_handle, &key_uid);
    rnp_key_get_keyid(key_handle, &key_id);
    rnp_key_get_alg(key_handle, &key_alg);
    rnp_key_get_bits(key_handle, &key_bits);

    bool have_secret = false;
    rnp_key_have_secret(key_handle,&have_secret);

#ifdef DEBUG_PGP_KEYRING_DUMP
    RsInfo() << (have_secret?"  [SECRET]":"          ") << " type: " << key_alg << "-" << key_bits << "  Key id: " << key_id<< " fingerprint: " << key_fprint << " Username: \"" << key_uid << "\"" ;
#endif

    // Trust level, flags (accepted connections, signatures) and time stamp are local state: they are set the
    // first time the entry is filled from a key, and kept when the key is imported again or gets new signatures.
    auto fill_cert = [key_alg,key_fprint](PGPCertificateInfo& cert,char *key_uid,const std::set<RsPgpId>& signers)
    {
        if(cert._fpr.isNull())
        {
            cert._trustLvl = 1 ;	// to be setup accordingly
            cert._validLvl = 1 ;	// to be setup accordingly
            cert._flags = 0 ;
            cert._time_stamp = 0 ;// "never" by default. Will be updated by trust database, and effective key usage.
        }

        extract_name_and_comment(key_uid,cert._name,cert._comment,cert._email);

        cert.signers = signers;

        if(!strcmp(key_alg,"RSA"))
            cert._type = PGPCertificateInfo::PGP_CERTIFICATE_TYPE_RSA ;
        else
        {
            cert._flags |= PGPCertificateInfo::PGP_CERTIFICATE_FLAG_UNSUPPORTED_ALGORITHM ;

            if(!strcmp(key_alg,"DSA"))
                cert._type = PGPCertificateInfo::PGP_CERTIFICATE_TYPE_DSA ;
        }

        cert._fpr = RsPgpFingerprint(key_fprint) ;
    };

    std::set<RsPgpId> signers;

    size_t signature_count = 0;
    rnp_key_get_signature_count(key_handle,&signature_count);

#ifdef DEBUG_PGP_KEYRING_DUMP
    RsDbg() << "Key " << key_id << " has " << signature_count << " signers." ;
#endif

    for(size_t i=0;i<signature_count;++i)
    {
        RNP_SIGNATURE_HANDLE_STRUCT(sig);

        if(rnp_key_get_signature_at(key_handle,i,&sig) != RNP_SUCCESS)
            throw std::runtime_error("Error getting signature data");

        RNP_BUFFER_STRUCT(suid);

        if(rnp_signature_get_keyid(sig,&suid) != RNP_SUCCESS)
            throw std::runtime_error("Error getting signature key id");

        signers.insert(RsPgpId(suid));
    }

    signers.insert(RsPgpId(key_id)); // in libRNP the signer of self-signed certificates is not reported in signers.

    {
        auto& cert(_public_keyring_map[ RsPgpId(key_id)]);
        fill_cert(cert,key_uid,signers) ;
    }

    if(have_secret)
    {
        auto& cert(_secret_keyring_map[ RsPgpId(key_id)]);
        fill_cert(cert,key_uid,signers) ;
    }
}

#ifdef TODO
bool OpenPGPSDKHandler::validateAndUpdateSignatures(PGPCertificateInfo& cert,const ops_keydata_t *keydata)
{
	ops_validate_result_t* result=(ops_validate_result_t*)ops_mallocz(sizeof *result);
	ops_boolean_t res = ops_validate_key_signatures(result,keydata,_pubring,cb_get_passphrase) ;

	if(res == ops_false)
	{
		static ops_boolean_t already = 0 ;
		if(!already)
		{
            RsErr() << "(WW) Error in OpenPGPSDKHandler::validateAndUpdateSignatures(). Validation failed for at least some signatures." ;
			already = 1 ;
		}
	}

	bool ret = false ;

	// Parse signers.
	//

	if(result != NULL)
		for(size_t i=0;i<result->valid_count;++i)
		{
			RsPgpId signer_id(result->valid_sigs[i].signer_id);

			if(cert.signers.find(signer_id) == cert.signers.end())
			{
				cert.signers.insert(signer_id) ;
				ret = true ;
			}
		}

	ops_validate_result_free(result) ;

	return ret ;
}
#endif

RNPPGPHandler::~RNPPGPHandler()
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    rnp_ffi_destroy(mRnpFfi);
#ifdef DEBUG_PGPHANDLER
    RsErr() << "Freeing OpenPGPSDKHandler. Deleting keyrings." ;
#endif

    std::lock_guard<std::mutex> lock(mPreloadMtx);

    if(mPreloadedPubring != nullptr)
        rnp_ffi_destroy(mPreloadedPubring);
}

#ifdef TO_REMOVE
void OpenPGPSDKHandler::printOPSKeys() const
{
    RsErr() << "Public keyring list from OPS:" ;
    ops_keyring_list(_pubring) ;
}
#endif

bool RNPPGPHandler::haveSecretKey(const RsPgpId& id) const
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    bool result = _secret_keyring_map.find(id) != _secret_keyring_map.end();

    RsDbg() << "HaveSecretKey: " << id << " : " << result ;
    return result;
}

bool RNPPGPHandler::GeneratePGPCertificate(const std::string& name, const std::string& email, const std::string& passphrase, RsPgpId& pgpId, const int keynumbits, std::string& errString)
{
	// Some basic checks
	
	if(!RsDiscSpace::checkForDiscSpace(RS_PGP_DIRECTORY))
	{
		errString = std::string("(EE) low disc space in pgp directory. Can't write safely to keyring.") ;
		return false ;
	}
	if(name.length() > PGP_CERTIFICATE_LIMIT_MAX_NAME_SIZE)
	{
		errString = std::string("(EE) name in certificate exceeds the maximum allowed name size") ;
		return false ;
	}
	if(email.length() > PGP_CERTIFICATE_LIMIT_MAX_EMAIL_SIZE)
	{
		errString = std::string("(EE) email in certificate exceeds the maximum allowed email size") ;
		return false ;
	}
	if(passphrase.length() > PGP_CERTIFICATE_LIMIT_MAX_PASSWD_SIZE)
	{
		errString = std::string("(EE) passphrase in certificate exceeds the maximum allowed passphrase size") ;
		return false ;
	}
	if(keynumbits % 1024 != 0)
	{
		errString = std::string("(EE) RSA key length is not a multiple of 1024") ;
		return false ;
	}

    {
        // Now the real thing
        RsStackMutex mtx(pgphandlerMtx) ;			// lock access to PGP memory structures.
        RsStackFileLock flck(_pgp_lock_filename) ;	// lock access to PGP directory.

        RNP_OP_GENERATE_STRUCT(generate);

        if(rnp_op_generate_create(&generate,mRnpFfi,"rsa") != RNP_SUCCESS)
        {
            errString = std::string("(EE) cannot create RNP gey generation structure");
            return false;
        }

        auto s = std::string(name) + " (Generated by RetroShare) <" + email + ">" ;

        rnp_op_generate_set_bits(generate,keynumbits);
        rnp_op_generate_set_hash(generate,"SHA256");
        rnp_op_generate_set_protection_password(generate,passphrase.c_str());
        rnp_op_generate_set_protection_cipher(generate,"AES256");
        rnp_op_generate_set_protection_iterations(generate,8192);
        rnp_op_generate_clear_usage(generate);
        rnp_op_generate_add_usage(generate,"encrypt");
        rnp_op_generate_add_usage(generate,"certify");
        rnp_op_generate_add_usage(generate,"authenticate");
        rnp_op_generate_add_usage(generate,"sign");
        rnp_op_generate_set_userid(generate,s.c_str());
        rnp_op_generate_set_expiration(generate,0);

        if(rnp_op_generate_execute(generate) != RNP_SUCCESS)
        {
            errString = std::string("(EE) gey generation failed.");
            return false;
        }

        RNP_KEY_HANDLE_STRUCT(key);

        if(rnp_op_generate_get_key(generate,&key) != RNP_SUCCESS)
        {
            errString = std::string("(EE) cannot retrieve generated key.");
            return false;
        }

        RNP_BUFFER_STRUCT(buf);

        if(rnp_key_get_keyid(key,&buf) != RNP_SUCCESS)
        {
            errString = std::string("(EE) cannot retrieve key ID of generated key.");
            return false;
        }

        pgpId = RsPgpId(buf);

        initCertificateInfo(key);
        privateTrustCertificate(pgpId,PGPCertificateInfo::PGP_CERTIFICATE_TRUST_ULTIMATE) ;

        locked_saveKeyring(true);
    }
    syncDatabase();

    return true;
#ifdef TODO
    // 1 - generate keypair - RSA-2048
	//
	ops_user_id_t uid ;
	char *s = strdup((name + " (Generated by RetroShare) <" + email + ">" ).c_str()) ;
	uid.user_id = (unsigned char *)s ;
	unsigned long int e = 65537 ; // some prime number

	ops_keydata_t *key = ops_rsa_create_selfsigned_keypair(keynumbits, e, &uid) ;

	free(s) ;

	if(!key)
		return false ;

	// 2 - save the private key encrypted to a temporary memory buffer, so as to read an encrypted key to memory

	ops_create_info_t *cinfo = NULL ;
	ops_memory_t *buf = NULL ;
	ops_setup_memory_write(&cinfo, &buf, 0);

	if(!ops_write_transferable_secret_key(key,(unsigned char *)passphrase.c_str(),passphrase.length(),ops_false,cinfo))
	{
		errString = std::string("(EE) Cannot encode secret key to memory!!") ;
		return false ;
	}

	// 3 - read the memory chunk into an encrypted keyring
	
	ops_keyring_t *tmp_secring = allocateOPSKeyring() ;

	if(! ops_keyring_read_from_mem(tmp_secring, ops_false, buf))
	{
		errString = std::string("(EE) Cannot re-read key from memory!!") ;
		return false ;
	}
	ops_teardown_memory_write(cinfo,buf);	// cleanup memory

	// 4 - copy the encrypted private key to the private keyring
	
	pgpId = RsPgpId(tmp_secring->keys[0].key_id) ;
	addNewKeyToOPSKeyring(_secring,tmp_secring->keys[0]) ;
	initCertificateInfo(_secret_keyring_map[ pgpId ],&tmp_secring->keys[0],_secring->nkeys-1) ;

#ifdef DEBUG_PGPHANDLER
    RsErr() << "Added new secret key with id " << pgpId.toStdString() << " to secret keyring." ;
#endif
	ops_keyring_free(tmp_secring) ;
	free(tmp_secring) ;

	// 5 - add key to secret keyring on disk.
	
	cinfo = NULL ;
	std::string secring_path_tmp = _secring_path + ".tmp" ;

	if(RsDirUtil::fileExists(_secring_path) && !RsDirUtil::copyFile(_secring_path,secring_path_tmp))
	{
		errString= std::string("Cannot copy secret keyring !! Disk full? Out of disk quota?") ;
		return false ;
	}
	int fd=ops_setup_file_append(&cinfo, secring_path_tmp.c_str());

	if(!ops_write_transferable_secret_key(key,(unsigned char *)passphrase.c_str(),passphrase.length(),ops_false,cinfo))
	{
		errString= std::string("Cannot encode secret key to disk!! Disk full? Out of disk quota?") ;
		return false ;
	}
	ops_teardown_file_write(cinfo,fd) ;

	if(!RsDirUtil::renameFile(secring_path_tmp,_secring_path))
	{
		errString= std::string("Cannot rename tmp secret key file ") + secring_path_tmp + " into " + _secring_path +". Disk error?" ;
		return false ;
	}

	// 6 - copy the public key to the public keyring on disk
	
	cinfo = NULL ;
	std::string pubring_path_tmp = _pubring_path + ".tmp" ;

	if(RsDirUtil::fileExists(_pubring_path) && !RsDirUtil::copyFile(_pubring_path,pubring_path_tmp))
	{
		errString= std::string("Cannot encode secret key to disk!! Disk full? Out of disk quota?") ;
		return false ;
	}
	fd=ops_setup_file_append(&cinfo, pubring_path_tmp.c_str());

	if(!ops_write_transferable_public_key(key, ops_false, cinfo))
	{
		errString=std::string("Cannot encode secret key to memory!!") ;
		return false ;
	}
	ops_teardown_file_write(cinfo,fd) ;

	if(!RsDirUtil::renameFile(pubring_path_tmp,_pubring_path))
	{
		errString= std::string("Cannot rename tmp public key file ") + pubring_path_tmp + " into " + _pubring_path +". Disk error?" ;
		return false ;
	}
	// 7 - clean
	ops_keydata_free(key) ;

	// 8 - re-read the key from the public keyring, and add it to memory.

	_pubring_last_update_time = 0 ; // force update pubring from disk.
	locked_syncPublicKeyring() ;	

#ifdef DEBUG_PGPHANDLER
    RsErr() << "Added new public key with id " << pgpId.toStdString() << " to public keyring." ;
#endif

	// 9 - Update some flags.

    privateTrustCertificate(pgpId,PGPCertificateInfo::PGP_CERTIFICATE_TRUST_ULTIMATE) ;

	return true ;
#endif
}

#ifdef TO_REMOVE
std::string OpenPGPSDKHandler::makeRadixEncodedPGPKey(const ops_keydata_t *key,bool include_signatures)
{
   ops_create_info_t* cinfo;
	ops_memory_t *buf = NULL ;
   ops_setup_memory_write(&cinfo, &buf, 0);
	ops_boolean_t armoured = ops_true ;

	if(key->type == OPS_PTAG_CT_PUBLIC_KEY)
	{
		if(ops_write_transferable_public_key_from_packet_data(key,armoured,cinfo) != ops_true)
			return "ERROR: This key cannot be processed by RetroShare because\nDSA certificates are not yet handled." ;
	}
	else if(key->type == OPS_PTAG_CT_ENCRYPTED_SECRET_KEY)
	{
		if(ops_write_transferable_secret_key_from_packet_data(key,armoured,cinfo) != ops_true)
			return "ERROR: This key cannot be processed by RetroShare because\nDSA certificates are not yet handled." ;
	}
	else
	{
        ops_create_info_delete(cinfo);
        RsErr() << "Unhandled key type " << key->type ;
		return "ERROR: Cannot write key. Unhandled key type. " ;
	}

	ops_writer_close(cinfo) ;

	std::string res((char *)ops_memory_get_data(buf),ops_memory_get_length(buf)) ;
   ops_teardown_memory_write(cinfo,buf);

	if(!include_signatures)
	{
		std::string tmp ;
		if(PGPKeyManagement::createMinimalKey(res,tmp) )
			res = tmp ;
	}

	return res ;
}

const ops_keydata_t *OpenPGPSDKHandler::locked_getSecretKey(const RsPgpId& id) const
{
	std::map<RsPgpId,PGPCertificateInfo>::const_iterator res = _secret_keyring_map.find(id) ;

	if(res == _secret_keyring_map.end())
		return NULL ;
	else
		return ops_keyring_get_key_by_index(_secring,res->second._key_index) ;
}
const ops_keydata_t *OpenPGPSDKHandler::locked_getPublicKey(const RsPgpId& id,bool stamp_the_key) const
{
	std::map<RsPgpId,PGPCertificateInfo>::const_iterator res = _public_keyring_map.find(id) ;

	if(res == _public_keyring_map.end())
		return NULL ;
	else
	{
		if(stamp_the_key)		// Should we stamp the key as used?
		{
			static rstime_t last_update_db_because_of_stamp = 0 ;
			rstime_t now = time(NULL) ;

			res->second._time_stamp = now ;

			if(now > last_update_db_because_of_stamp + 3600) // only update database once every hour. No need to do it more often.
			{
				_trustdb_changed = true ;
				last_update_db_because_of_stamp = now ;
			}
		}
		return ops_keyring_get_key_by_index(_pubring,res->second._key_index) ;
	}
}
#endif

std::string RNPPGPHandler::SaveCertificateToString(const RsPgpId& /* id */,bool /* include_signatures */) const
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.
    RsErr() << " function " << __PRETTY_FUNCTION__ << " Not implemented yet." << std::endl;
    assert(false);
    return std::string();
#ifdef TODO
	const ops_keydata_t *key = locked_getPublicKey(id,false) ;

	if(key == NULL)
	{
        RsErr() << "Cannot output key " << id.toStdString() << ": not found in keyring." ;
		return "" ;
	}

	return makeRadixEncodedPGPKey(key,include_signatures) ;
#endif
}

bool RNPPGPHandler::exportPublicKey( const RsPgpId& id, unsigned char*& mem_block, size_t& mem_size, bool armoured, bool include_signatures ) const
{
    RS_STACK_MUTEX(pgphandlerMtx);

    mem_block = nullptr; mem_size = 0; // clear just in case

    RNP_OUTPUT_STRUCT(output);
    RNP_KEY_HANDLE_STRUCT(key_handle);

    try
    {
        if(rnp_output_to_memory(&output,0) != RNP_SUCCESS)
            throw std::runtime_error("Cannot create output structure");

        if(!locateKeyById(mRnpFfi,id,&key_handle))
            throw std::runtime_error("Cannot find PGP key " + id.toStdString() + " to export.");

        uint32_t flags = armoured? RNP_KEY_EXPORT_ARMORED : 0;
        flags |= RNP_KEY_EXPORT_PUBLIC;

        if(rnp_key_export(key_handle, output, flags) != RNP_SUCCESS)
            throw std::runtime_error("Key export failed ID=" + id.toStdString() + " to export.");

        if(rnp_output_memory_get_buf(output, &mem_block, &mem_size, true) != RNP_SUCCESS)
            throw std::runtime_error("Cannot extract key data from output structure.");

        if(!include_signatures)
        {
            size_t new_size;
            PGPKeyManagement::makeMinimalKey(mem_block, mem_size, new_size);
            mem_size = new_size;
        }
        return true;
    }
    catch (std::exception& e)
    {
        RS_ERR(std::string("Cannot export key: ")+e.what());
        return false;
    }
}

bool RNPPGPHandler::exportGPGKeyPair(const std::string& filename,const RsPgpId& id) const
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    RNP_OUTPUT_STRUCT(output);
    RNP_KEY_HANDLE_STRUCT(key_handle);

    try
    {
        if(rnp_output_to_path(&output,filename.c_str()) != RNP_SUCCESS)
            throw std::runtime_error("Cannot create output structure");

        if(!locateKeyById(mRnpFfi,id,&key_handle))
            throw std::runtime_error("Cannot find PGP key " + id.toStdString() + " to export.");

        uint32_t flags = RNP_KEY_EXPORT_ARMORED ;

        if(rnp_key_export(key_handle, output, flags | RNP_KEY_EXPORT_PUBLIC) != RNP_SUCCESS)
            throw std::runtime_error("Key export failed ID=" + id.toStdString() + " to export.");

        if(rnp_key_export(key_handle, output, flags | RNP_KEY_EXPORT_SECRET) != RNP_SUCCESS)
            throw std::runtime_error("Private key export failed ID=" + id.toStdString() + " to export.");

        return true;
    }
    catch (std::exception& e)
    {
        RS_ERR(std::string("Cannot export key pair: ")+e.what());
        return false;
    }
}

bool RNPPGPHandler::exportGPGKeyPairToString( std::string& /* data */, const RsPgpId& /* exportedKeyId */, bool /* includeSignatures */, std::string& /* errorMsg */ ) const
{
	RS_STACK_MUTEX(pgphandlerMtx);

    NOT_IMPLEMENTED;
    return false;
#ifdef TODO
	const ops_keydata_t *pubkey = locked_getPublicKey(exportedKeyId,false);

	if(!pubkey)
	{
		errorMsg = "Cannot output key " + exportedKeyId.toStdString() +
		           ": not found in public keyring.";
		return false;
	}
	const ops_keydata_t *seckey = locked_getSecretKey(exportedKeyId);

	if(!seckey)
	{
		errorMsg = "Cannot output key " + exportedKeyId.toStdString() +
		           ": not found in secret keyring.";
		return false;
	}

	data  = makeRadixEncodedPGPKey(pubkey, includeSignatures);
	data += "\n";
	data += makeRadixEncodedPGPKey(seckey, includeSignatures);
	data += "\n";
	return true;
#endif
}

// Probe (debug only): how long each step of reading the key out of a
// certificate takes, logged when the whole takes CERT_PARSE_PROBE_MS or more.
// A chat message with a certificate link waited 145 to 643 ms in it on the GUI
// thread with a few ms of CPU. The object is declared first in
// getGPGDetailsFromBinaryBlock(), so that its destructor runs once the RNP
// objects are freed and the kept context is emptied and given back, and times
// that cleanup too. The first step takes the context: the kept one (try-lock),
// or one made for this read when another thread holds the kept one. Each step
// gives the CPU time of the thread (on Windows in clock ticks of about 15.6 ms)
// and, on Linux and macOS, the hard page faults (of the thread on Linux, of the
// process on macOS), to tell a wait for the disk or for a processor from work.
namespace {
static const double CERT_PARSE_PROBE_MS = 50.0 ;

class CertParsePgpProbe
{
public:
	typedef std::chrono::steady_clock Clock ;

	struct Sample
	{
		Clock::time_point t ;
		double cpuMs = 0 ;
		long hardFaults = -1 ;
		bool taken = false ;
	};

	explicit CertParsePgpProbe(size_t bytes) : mBytes(bytes), mStart(sample()) {}

	void contextReady(bool kept) { mContext = sample() ; mKept = kept ; }
	void inputOpened()    { mInput = sample() ; }
	void contextEmptied() { mEmptied = sample() ; }
	void keysLoaded()     { mLoaded = sample() ; }
	void detailsRead()    { mDetails = sample() ; }

	~CertParsePgpProbe()
	{
		const Sample end = sample() ;

		if(ms(mStart.t,end.t) < CERT_PARSE_PROBE_MS)
			return ;

		Sample last = mStart ;
		std::ostringstream out ;
		out << std::fixed << std::setprecision(2) ;
		out << "CERT-PARSE pgp block: " << ms(mStart.t,end.t) << " ms" ;
		costs(out,mStart,end) ;
		out << " for a key of " << mBytes << " bytes" ;
#if (defined(__linux__) && !defined(__ANDROID__)) || defined(__APPLE__)
		char name[64] = "" ;
		if(pthread_getname_np(pthread_self(),name,sizeof(name)) == 0 && name[0])
			out << " on thread " << name ;
#endif
		out << ": " ;
		step(out,mKept ? "kept context" : "own context",mContext,last) ;
		step(out,", input",mInput,last) ;
		step(out,", context emptied",mEmptied,last) ;
		step(out,", load keys",mLoaded,last) ;
		step(out,", key id, uid and signatures",mDetails,last) ;
		out << ", cleanup " << ms(last.t,end.t) << " ms" ;
		costs(out,last,end) ;
		RsWarn() << out.str() ;
	}

private:
	static Sample sample()
	{
		Sample s ;
		s.t = Clock::now() ;
		s.taken = true ;
#ifdef WINDOWS_SYS
		FILETIME creation, exitTime, kernel, user ;
		if(GetThreadTimes(GetCurrentThread(),&creation,&exitTime,&kernel,&user))
		{
			ULARGE_INTEGER k, u ;
			k.LowPart = kernel.dwLowDateTime ; k.HighPart = kernel.dwHighDateTime ;
			u.LowPart = user.dwLowDateTime ;   u.HighPart = user.dwHighDateTime ;
			s.cpuMs = (k.QuadPart + u.QuadPart) / 1e4 ;
		}
#else
		struct timespec ts ;
		if(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&ts) == 0)
			s.cpuMs = ts.tv_sec * 1e3 + ts.tv_nsec / 1e6 ;

		struct rusage ru ;
#ifdef RUSAGE_THREAD
		if(getrusage(RUSAGE_THREAD,&ru) == 0)
#else
		if(getrusage(RUSAGE_SELF,&ru) == 0)
#endif
			s.hardFaults = ru.ru_majflt ;
#endif
		return s ;
	}
	static double ms(Clock::time_point from,Clock::time_point to)
	{
		return std::chrono::duration<double,std::milli>(to - from).count() ;
	}
	static void costs(std::ostringstream& out,const Sample& from,const Sample& to)
	{
		out << " (cpu " << to.cpuMs - from.cpuMs ;
		if(from.hardFaults >= 0 && to.hardFaults >= 0)
			out << ", hard faults " << to.hardFaults - from.hardFaults ;
		out << ")" ;
	}
	static void step(std::ostringstream& out,const char *name,const Sample& s,Sample& last)
	{
		if(!s.taken)
		{
			out << name << " not reached" ;
			return ;
		}
		out << name << " " << ms(last.t,s.t) << " ms" ;
		costs(out,last,s) ;
		last = s ;
	}

	size_t mBytes ;
	bool mKept = false ;
	Sample mStart, mContext, mInput, mEmptied, mLoaded, mDetails ;
};

/* Probe (debug only): the step of a key read open now, for the stall watchdog
 * of the GUI, which takes the stack of the main thread while it waits in it
 * (rs_gui_region_current() and rs_gui_region_wait() below). One slot: the
 * first thread to enter holds it until it leaves, a region entered meanwhile
 * by another thread is not shown. Only the holder writes; the slot is a
 * seqlock, its sequence number is odd while it is written, and changes at each
 * enter and leave. */
struct GuiRegionSlot
{
	std::atomic<uint64_t> thread {0};          ///< native id of the holder, 0: free
	std::atomic<uint64_t> seq {0};
	std::atomic<const char*> name {nullptr};   ///< a string literal
	std::atomic<int64_t> startNs {0};          ///< steady clock; 0: no region open

	std::mutex wakeMtx;
	std::condition_variable wake;
	uint64_t enters = 0;                       ///< under wakeMtx
};

GuiRegionSlot& guiRegionSlot()
{
	static GuiRegionSlot slot ;
	return slot ;
}

int64_t guiRegionNowNs()
{
	return std::chrono::duration_cast<std::chrono::nanoseconds>(
	            std::chrono::steady_clock::now().time_since_epoch() ).count() ;
}

uint64_t guiRegionThreadId()
{
#ifdef WINDOWS_SYS
	return GetCurrentThreadId() ;
#elif defined(__linux__)
	return static_cast<uint64_t>(syscall(SYS_gettid)) ;
#elif defined(__APPLE__)
	uint64_t id = 0 ;
	pthread_threadid_np(nullptr,&id) ;
	return id ;
#else
	return (uint64_t)(uintptr_t) pthread_self() ;
#endif
}

class GuiRegion
{
public:
	explicit GuiRegion(const char *name) : mSlot(guiRegionSlot())
	{
		uint64_t none = 0 ;
		mHeld = mSlot.thread.compare_exchange_strong(none,guiRegionThreadId()) ;
		if(!mHeld)
			return ;

		write(name,guiRegionNowNs()) ;
		{
			std::lock_guard<std::mutex> lock(mSlot.wakeMtx) ;
			++mSlot.enters ;
		}
		mSlot.wake.notify_all() ;
	}

	~GuiRegion()
	{
		if(!mHeld)
			return ;

		write(nullptr,0) ;
		mSlot.thread.store(0,std::memory_order_release) ;
	}

private:
	void write(const char *name,int64_t startNs)
	{
		const uint64_t seq = mSlot.seq.load(std::memory_order_relaxed) ;
		mSlot.seq.store(seq + 1,std::memory_order_relaxed) ;
		std::atomic_thread_fence(std::memory_order_release) ;
		mSlot.name.store(name,std::memory_order_relaxed) ;
		mSlot.startNs.store(startNs,std::memory_order_relaxed) ;
		mSlot.seq.store(seq + 2,std::memory_order_release) ;
	}

	GuiRegionSlot& mSlot ;
	bool mHeld = false ;
};
}

/** For the stall watchdog of the GUI, a probe, not an API: the step of a key
 * read open now. Returns 1 and fills @p name (a string literal), @p thread
 * (Windows thread id, Linux tid, macOS thread id), @p ageNs and @p seq (the
 * same for the whole region, another one for the next) when one is open, else
 * 0. Plain C, so that a caller can look it up at run time and do without it in
 * a build that lacks it. */
extern "C"
#if defined(__GNUC__) && !defined(_WIN32)
__attribute__((visibility("default")))
#endif
int rs_gui_region_current(const char **name, uint64_t *thread, int64_t *ageNs, uint64_t *seq)
{
	GuiRegionSlot& slot(guiRegionSlot()) ;

	const uint64_t s = slot.seq.load(std::memory_order_acquire) ;
	if(s & 1)
		return 0 ; // being written
	const uint64_t holder = slot.thread.load(std::memory_order_relaxed) ;
	const char *n = slot.name.load(std::memory_order_relaxed) ;
	const int64_t start = slot.startNs.load(std::memory_order_relaxed) ;
	std::atomic_thread_fence(std::memory_order_acquire) ;
	if(slot.seq.load(std::memory_order_relaxed) != s || !start || !n || !holder)
		return 0 ;

	*name = n ;
	*thread = holder ;
	*ageNs = guiRegionNowNs() - start ;
	*seq = s ;
	return 1 ;
}

/** For the stall watchdog of the GUI, a probe, not an API: waits until a
 * region is entered or @p timeoutMs ms have passed. Returns 1 when a region
 * was entered, else 0. An entry just before the call is not seen: the caller
 * looks with rs_gui_region_current() as well. */
extern "C"
#if defined(__GNUC__) && !defined(_WIN32)
__attribute__((visibility("default")))
#endif
int rs_gui_region_wait(int timeoutMs)
{
	GuiRegionSlot& slot(guiRegionSlot()) ;
	std::unique_lock<std::mutex> lock(slot.wakeMtx) ;
	const uint64_t enters = slot.enters ;
	return slot.wake.wait_for(lock,std::chrono::milliseconds(timeoutMs),
	                          [&slot,enters]() { return slot.enters != enters ; }) ? 1 : 0 ;
}

bool RNPPGPHandler::getGPGDetailsFromBinaryBlock(const unsigned char *mem_block,size_t mem_size,RsPgpId& key_id, std::string& name, std::list<RsPgpId>& signers) const
{
    CertParsePgpProbe probe(mem_size);	// first, so that it is destroyed last

    // The kept context, unless another thread reads a key with it: then a context made for this read, so
    // that no thread waits for another one (the GUI thread for the keys of friends at start, for instance).
    std::unique_lock<std::mutex> lock(mParseFfi.mtx, std::try_to_lock);
    RNP_FFI_STRUCT(own_ffi);

    if(lock.owns_lock() && mParseFfi.ffi == nullptr)
    {
        FFI_CREATE(mParseFfi.ffi);
    }
    const bool kept = lock.owns_lock() && mParseFfi.ffi != nullptr;

    if(!kept)
    {
        FFI_CREATE(own_ffi);
    }
    const rnp_ffi_t read_ffi = kept ? mParseFfi.ffi : own_ffi;
    probe.contextReady(kept);

    if(read_ffi == nullptr)
    {
        RS_ERR("ERROR: cannot create an RNP context to read the key");
        return false;
    }

    // The kept context is emptied whatever happens below, once the key handles are freed: the next read
    // finds no key in it.
    struct Unload
    {
        rnp_ffi_t ffi;
        ~Unload() { if(ffi != nullptr) rnp_unload_keys(ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET); }
    } unload { kept ? read_ffi : nullptr };

    try
    {
        RNP_INPUT_STRUCT(input); // do_copy=false still allocates the source and its 32 KB read buffer
        if(rnp_input_from_memory(&input,(uint8_t*)mem_block,mem_size,false) != RNP_SUCCESS)
            throw std::runtime_error("Cannot open supplied memory block. Memory access error.") ;
        probe.inputOpened();

        rnp_ffi_t tmp_ffi = read_ffi;
        size_t left = 0;

        if(rnp_unload_keys(tmp_ffi, RNP_KEY_UNLOAD_PUBLIC | RNP_KEY_UNLOAD_SECRET) != RNP_SUCCESS
                || rnp_get_public_key_count(tmp_ffi,&left) != RNP_SUCCESS || left != 0)
            throw std::runtime_error("Cannot empty the RNP context used to read keys.") ;
        probe.contextEmptied();

        rnp_result_t loaded;
        {
            GuiRegion region("rnp load keys");	// the GUI stall watchdog takes the stack of the main thread in it
            loaded = rnp_load_keys(tmp_ffi, RNP_KEYSTORE_GPG, input, RNP_LOAD_SAVE_PUBLIC_KEYS);
        }
        if(loaded != RNP_SUCCESS)
            throw std::runtime_error("Cannot interpret supplied memory block as public key.") ;
        probe.keysLoaded();

        size_t pub_count;
        rnp_get_public_key_count(tmp_ffi,&pub_count);

        if(pub_count == 0)
            throw std::runtime_error("Supplied memory block does not contain any key");
        else if(pub_count > 1)
            throw std::runtime_error("Supplied memory block contain more than one key (" + RsUtil::NumberToString(pub_count) + " found)");

        {
            rnp_identifier_iterator_t it;
            rnp_identifier_iterator_create(tmp_ffi,&it,RNP_IDENTIFIER_KEYID);

            const char *key_identifier = nullptr;
            if(rnp_identifier_iterator_next(it,&key_identifier) != RNP_SUCCESS)
                throw std::runtime_error("Error while reaching first key");

            key_id = RsPgpId(key_identifier);
            rnp_identifier_iterator_destroy(it);
        }

#ifdef DEBUG_PGPHANDLER
        RsDbg() << "Binary block contains key ID " << key_id.toStdString() ;
#endif

        RNP_KEY_HANDLE_STRUCT(key_handle);
        if(!locateKeyById(tmp_ffi,key_id,&key_handle))
            throw std::runtime_error("Error while reaching first key data");

        RNP_BUFFER_STRUCT(uid);

        if(rnp_key_get_primary_uid(key_handle,&uid) != RNP_SUCCESS)
            throw std::runtime_error("Error while getting key uid");

        name = std::string(uid);
        size_t signature_count = 0;

        if(rnp_key_get_signature_count(key_handle,&signature_count) != RNP_SUCCESS)
            throw std::runtime_error("Error getting signature count");

        for(size_t i=0;i<signature_count;++i)
        {
            RNP_SIGNATURE_HANDLE_STRUCT(sig);

            if(rnp_key_get_signature_at(key_handle,i,&sig) != RNP_SUCCESS)
                throw std::runtime_error("Error getting signature data");

            RNP_BUFFER_STRUCT(suid);

            if(rnp_signature_get_keyid(sig,&suid) != RNP_SUCCESS)
                throw std::runtime_error("Error getting signature key id");

            signers.push_back(RsPgpId(suid));
        }
        probe.detailsRead();
        return true;
    }
    catch(std::exception& e)
    {
        RS_ERR("ERROR: ",e.what());
        return false;
    }
}

RNPPGPHandler::ParseFfi::ParseFfi()
{
    FFI_CREATE(ffi);
}

RNPPGPHandler::ParseFfi::~ParseFfi()
{
    if(ffi != nullptr)
        rnp_ffi_destroy(ffi);
}

// static in order to make sure we're not using members from the RNPPGPHandler class.
static bool checkGPGKeyPair(rnp_ffi_t tmp_ffi,
                            RsPgpId& imported_key_id,
                            RsPgpFingerprint& fprint,
                            std::string& username,
                            std::string& key_algorithm,
                            uint32_t& key_size)
{
    size_t pub_count;
    size_t sec_count;

    rnp_get_public_key_count(tmp_ffi,&pub_count);
    rnp_get_secret_key_count(tmp_ffi,&sec_count);

    if(pub_count != 1) throw std::runtime_error("Expected 1 public key: found "+RsUtil::NumberToString(pub_count));
    if(sec_count != 1) throw std::runtime_error("Expected 1 secret key: found "+RsUtil::NumberToString(sec_count));

    {
        rnp_identifier_iterator_t it;
        rnp_identifier_iterator_create(tmp_ffi,&it,RNP_IDENTIFIER_KEYID);
        const char *key_identifier = nullptr;

        rnp_identifier_iterator_next(it,&key_identifier);

        if(key_identifier == nullptr)
            throw std::runtime_error("no key identifier found in this keypair");

        imported_key_id = RsPgpId(key_identifier);
        rnp_identifier_iterator_destroy(it);
    }

    // check that the key has public and secret key for the same key

    RNP_KEY_HANDLE_STRUCT(key_handle);
    RNP_BUFFER_STRUCT(key_fprint);
    RNP_BUFFER_STRUCT(key_uid);
    RNP_BUFFER_STRUCT(key_alg);
    uint32_t key_bits;

    locateKeyById(tmp_ffi,imported_key_id,&key_handle);

    rnp_key_get_fprint(key_handle, &key_fprint);
    rnp_key_get_primary_uid(key_handle, &key_uid);
    rnp_key_get_alg(key_handle, &key_alg);
    rnp_key_get_bits(key_handle, &key_bits);

    key_size = key_bits;
    username = std::string(key_uid);
    fprint = RsPgpFingerprint(key_fprint);
    key_algorithm = std::string(key_alg);

    bool have_secret = false;
    rnp_key_have_secret(key_handle,&have_secret);

    return have_secret; // there's exactly 1 sec/pub key each, so if that key has secret part, it matches the public one.
}

static bool testKeyPairInput(rnp_input_t keyfile,RsPgpId& imported_key_id)
{
        RNP_FFI_STRUCT(tmp_ffi);
        FFI_CREATE(tmp_ffi);

        uint32_t flags = RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS ;

        if (rnp_load_keys(tmp_ffi, RNP_KEYSTORE_GPG, keyfile, flags) != RNP_SUCCESS)
        {
            RsErr() << "RNPPGPHandler::RNPPGPHandler(): cannot read public keyring. File access error." ;
            return false;
        }

        RsPgpFingerprint key_fingerprint;
        std::string key_username;
        std::string key_algorithm;
        uint32_t key_size;

        if(!checkGPGKeyPair(tmp_ffi,imported_key_id,key_fingerprint,key_username,key_algorithm,key_size))
            return false;

        RsInfo() << "Imported " << key_algorithm << "-" << key_size << " key pair. Key id: " << imported_key_id
                 << " fingerprint: " << key_fingerprint << " Username: \"" << key_username << "\"" ;

        return true;
}

bool RNPPGPHandler::importKeyPairData(rnp_input_t input)
{
    RS_STACK_MUTEX(pgphandlerMtx);

    // Import the key in the actual keyring.

    RNP_BUFFER_STRUCT(result);
    size_t old_public_key_count = 0;
    rnp_get_public_key_count(mRnpFfi,&old_public_key_count);

    if(rnp_import_keys(mRnpFfi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS,&result) != RNP_SUCCESS)
        throw std::runtime_error("RNPPGPHandler::RNPPGPHandler(): cannot read public keyring. File access error.") ;

    size_t new_public_key_count = 0;
    rnp_get_public_key_count(mRnpFfi,&new_public_key_count);

    RsInfo() << "Loaded keypair. Info is: " << result;
    RsInfo() << "Old key count: " << old_public_key_count << ", new key count:" << new_public_key_count ;

    // sync the keyring.

    _pubring_changed = true;
    locked_saveKeyring(true);

    return true;
}

// RetroShare 0.6.7 and older end an exported profile with an empty line after the last armor block. librnp takes what
// follows a block for the start of another one, and refuses all the keys when it finds none. Binary keys are left as
// they are: their last byte may have the value of a white space.

static std::string withoutSpaceAfterArmor(const std::string& data)
{
    static const std::string armor_end("-----");

    const size_t size = data.find_last_not_of(" \t\r\n") + 1;    // 0 when there is nothing but white space

    if(size < armor_end.size() || data.compare(size - armor_end.size(),armor_end.size(),armor_end) != 0)
        return data;

    return data.substr(0,size);
}

static std::string readKeyFile(const std::string& filename)
{
    FILE *f = RsDirUtil::rs_fopen(filename.c_str(),"rb");    // takes UTF-8 names on Windows too

    if(!f)
        throw std::runtime_error("Cannot open file " + filename);

    std::string data;
    char buffer[4096];
    size_t n;

    while((n = fread(buffer,1,sizeof(buffer),f)) > 0)
        data.append(buffer,n);

    const bool failed = ferror(f);
    fclose(f);

    if(failed)
        throw std::runtime_error("Cannot read file " + filename);

    return data;
}

bool RNPPGPHandler::importGPGKeyPair(const std::string& filename,RsPgpId& imported_key_id,std::string& import_error)
{
    if(!RsDirUtil::fileExists(filename))
        throw std::runtime_error("File " + filename + " does not exist.");

    // First, check how many keys we have, tht there is a secret key, etc.
    // We have to create twice the rnp_input_t structure, because once we read it, the next read will get nothing.

    try
    {
        const std::string key_data = withoutSpaceAfterArmor(readKeyFile(filename));

        {
            RNP_INPUT_STRUCT(keyfile);

            /* load public keyring */
            if (rnp_input_from_memory(&keyfile, (uint8_t*)key_data.c_str(),key_data.size(),false) != RNP_SUCCESS)
                throw std::runtime_error("Cannot create input structure.") ;

            if(!testKeyPairInput(keyfile,imported_key_id))
                throw std::runtime_error("This file is not a profile: no key pair with a secret key could be read from it.");
        }

        // Then input the file in actual keyring

        RNP_INPUT_STRUCT(keyfile);

        if (rnp_input_from_memory(&keyfile, (uint8_t*)key_data.c_str(),key_data.size(),false) != RNP_SUCCESS)
            throw std::runtime_error("Cannot create input structure.") ;

        if(!importKeyPairData(keyfile))
            throw std::runtime_error("Data inport failed.") ;

        // check that the key was actually imported

        RNP_KEY_HANDLE_STRUCT(key_handle);

        if(!locateKeyById(mRnpFfi,imported_key_id,&key_handle))
            throw std::runtime_error("Key import check failed: imported key is missing from keyring.");

        initCertificateInfo(key_handle) ;
        import_error.clear();
        return true;
    }
    catch (std::exception& e)
    {
        import_error = e.what();
        RS_ERR("Cannot import GPG keypair. ERROR: "+std::string(e.what()))   ;
        return false;
    }
}

bool RNPPGPHandler::importGPGKeyPairFromString(const std::string &data, RsPgpId &imported_key_id, std::string &import_error)
{
    try
    {
        const std::string key_data = withoutSpaceAfterArmor(data);

        {
            RNP_INPUT_STRUCT(keyfile);

            /* load public keyring */
            if (rnp_input_from_memory(&keyfile, (uint8_t*)key_data.c_str(),key_data.size(),false) != RNP_SUCCESS)
                throw std::runtime_error("Cannot create input structure.") ;

            if(!testKeyPairInput(keyfile,imported_key_id))
                throw std::runtime_error("This text is not a profile: no key pair with a secret key could be read from it.");
        }

        // Then input the file in actual keyring

        RNP_INPUT_STRUCT(keyfile);

        if (rnp_input_from_memory(&keyfile, (uint8_t*)key_data.c_str(),key_data.size(),false) != RNP_SUCCESS)
            throw std::runtime_error("Cannot create input structure.") ;

        if(!importKeyPairData(keyfile))
            throw std::runtime_error("Data inport failed.") ;

        // check that the key was actually imported

        RNP_KEY_HANDLE_STRUCT(key_handle);

        if(!locateKeyById(mRnpFfi,imported_key_id,&key_handle))
            throw std::runtime_error("Key import check failed: imported key is missing from keyring.");

        initCertificateInfo(key_handle) ;
        import_error.clear();
        return true;
    }
    catch(std::exception& e)
    {
        import_error = e.what();
        RS_ERR("Cannot import GPG keypair. ERROR: "+std::string(e.what()))   ;
        return false;
    }
}

bool RNPPGPHandler::LoadCertificate(const unsigned char *data,uint32_t data_len,
                                    bool /* armoured */,RsPgpId& id,std::string& /* error_string */)
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.
#ifdef DEBUG_PGPHANDLER
    RsErr() << "Reading new key from string: " ;
#endif

    RNP_INPUT_STRUCT(input); // do_copy=false still allocates the source and its 32 KB read buffer

    if(rnp_input_from_memory(&input,(uint8_t*)data,data_len,false) != RNP_SUCCESS)
        return false;

    size_t old_key_count = 0;
    size_t new_key_count = 0;

    rnp_get_public_key_count(mRnpFfi,&old_key_count);

    uint32_t flags = RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE;
    RNP_BUFFER_STRUCT(result);

    if(rnp_import_keys(mRnpFfi,input,flags,&result) != RNP_SUCCESS)
        return false;

    // Parse the json output. This is extremely coarse parsing work. Using jsoncpp would be much cleaner.
    // Another way to go would be to importe into a tmp keyring and parse the key.

    std::string resultstr(result);
    const std::string fprint_str("\"fingerprint\":\"");
    auto pos = resultstr.find(fprint_str);

    if(pos == std::string::npos)
    {
        RsErr() << "Cannot find fingerprint of loaded key in the following text: " << result;
        RsErr() << "Is this a bug?";
        return false;
    }
    if(resultstr.find(fprint_str,pos+1) != std::string::npos)	// check that there's only one fingerprint
    {
        RsErr() << "Multiple fingerprints in the following text: " << result;
        RsErr() << "This is inconsistent.";
        return false;
    }
    id = RsPgpId(resultstr.substr(pos+16+23,16));

    if(id.isNull())
    {
        RsErr()<< "Error while parsing fingerprint from result string." ;
        return false;
    }
    rnp_get_public_key_count(mRnpFfi,&new_key_count);

    RsInfo() << "Loaded " << new_key_count - old_key_count <<  " new keys." ;
    RsInfo() << "Loaded information: " << result ;
    RsInfo() << "Loaded key ID: " << id.toStdString() ;

    // try to locate the key in the keyring, to check that it's been imported correctly

    RNP_KEY_HANDLE_STRUCT(key_handle);

    if(!locateKeyById(mRnpFfi,id,&key_handle))
    {
        RsErr() << "Something went wrong: cannot locate key ID " << id << " in public keyring." ;
        return false;
    }
    RsInfo() << "Key ID " << id << " is in public keyring." ;

    initCertificateInfo(key_handle) ;

    // What the import did to the keyring decides what is saved: a new key is added at the end of the
    // keyring file, a key that was already there and did not change needs no save at all, and anything
    // else (a key updated with new signatures, a status we do not know) saves the whole keyring.

    if(resultstr.find("\"public\":\"new\"") != std::string::npos)
        _new_public_keys.insert(id);
    else if(resultstr.find("\"public\":\"unchanged\"") == std::string::npos)
        _pubring_changed = true;

    return true;
}

#ifdef TO_REMOVE
bool OpenPGPSDKHandler::locked_addOrMergeKey(ops_keyring_t *keyring,std::map<RsPgpId,PGPCertificateInfo>& kmap,const ops_keydata_t *keydata)
{
	bool ret = false ;
	RsPgpId id(keydata->key_id) ;

#ifdef DEBUG_PGPHANDLER
    RsErr() << "AddOrMergeKey():" ;
    RsErr() << "  id: " << id.toStdString() ;
#endif

	// See if the key is already in the keyring
	const ops_keydata_t *existing_key = NULL;
	std::map<RsPgpId,PGPCertificateInfo>::const_iterator res = kmap.find(id) ;

	// Checks that
	// 	- the key is referenced by keyid
	// 	- the map is initialized
	// 	- the fingerprint matches!
	//
	if(res == kmap.end() || (existing_key = ops_keyring_get_key_by_index(keyring,res->second._key_index)) == NULL)
	{
#ifdef DEBUG_PGPHANDLER
        RsErr() << "  Key is new. Adding it to keyring" ;
#endif
		addNewKeyToOPSKeyring(keyring,*keydata) ; // the key is new.
		initCertificateInfo(kmap[id],keydata,keyring->nkeys-1) ;
		existing_key = &(keyring->keys[keyring->nkeys-1]) ;
		ret = true ;
	}
	else
	{
		if(memcmp( existing_key->fingerprint.fingerprint,
		           keydata->fingerprint.fingerprint,
		           RsPgpFingerprint::SIZE_IN_BYTES ))
		{
            RsErr() << "(EE) attempt to merge key with identical id, but different fingerprint!" ;
			return false ;
		}

#ifdef DEBUG_PGPHANDLER
        RsErr() << "  Key exists. Merging signatures." ;
#endif
		ret = mergeKeySignatures(const_cast<ops_keydata_t*>(existing_key),keydata) ;

		if(ret)
			initCertificateInfo(kmap[id],existing_key,res->second._key_index) ;
	}

	if(ret)
	{
		validateAndUpdateSignatures(kmap[id],existing_key) ;
		kmap[id]._time_stamp = time(NULL) ;
	}

	return ret ;
}
#endif

bool RNPPGPHandler::encryptData(const RsPgpId& key_id,bool armored,rnp_input_t input,rnp_output_t output)
{
    RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    RNP_OP_ENCRYPT_STRUCT(encrypt);

    if(rnp_op_encrypt_create(&encrypt, mRnpFfi, input, output) != RNP_SUCCESS)
        throw std::runtime_error("Cannot create encryption structure");

    rnp_op_encrypt_set_armor(encrypt, armored);
    rnp_op_encrypt_set_file_name(encrypt, nullptr);
    rnp_op_encrypt_set_file_mtime(encrypt, (uint32_t) time(NULL));
    rnp_op_encrypt_set_compression(encrypt, "ZIP", 6);
    rnp_op_encrypt_set_cipher(encrypt, RNP_ALGNAME_AES_256);
    rnp_op_encrypt_set_aead(encrypt, "None");

    RNP_KEY_HANDLE_STRUCT(key);

    locked_timeStampKey(key_id);

    if(!locateKeyById(mRnpFfi, key_id, &key))
        throw std::runtime_error("Cannot locate destination key " + key_id.toStdString() + " for encryption");

    if(rnp_op_encrypt_add_recipient(encrypt, key) != RNP_SUCCESS)
        throw std::runtime_error("Failed to add recipient " + key_id.toStdString() + " for encryption");

    // Execute encryption operation

    if(rnp_op_encrypt_execute(encrypt) != RNP_SUCCESS)
        throw std::runtime_error("Encryption operation failed.");

    return true;
}

bool RNPPGPHandler::encryptTextToFile(const RsPgpId& key_id,const std::string& text,const std::string& outfile)
{
    try
    {
        RNP_INPUT_STRUCT(input); // do_copy=false still allocates the source and its 32 KB read buffer
        RNP_OUTPUT_STRUCT(output);

        if(rnp_input_from_memory(&input, (uint8_t*)text.c_str(),text.size(),false) != RNP_SUCCESS)
            throw std::runtime_error("Cannot create input memory structure");

        if(rnp_output_to_path(&output, outfile.c_str()) != RNP_SUCCESS)
            throw std::runtime_error("Cannot create output structure");

        return encryptData(key_id,true,input,output);
    }
    catch(std::exception& e)
    {
        RS_ERR("Encryption failed with key " + key_id.toStdString() + ": "+e.what());
        return false;
    }
}

bool RNPPGPHandler::encryptDataBin(const RsPgpId& key_id,const void *data, const uint32_t len, unsigned char *encrypted_data, unsigned int *encrypted_data_len)
{
    // No lock here: encryptData() takes pgphandlerMtx and stamps the key itself. pgphandlerMtx is not
    // recursive, so taking it here too blocked the thread for good (like encryptTextToFile()).

    try
    {
        RNP_INPUT_STRUCT(input); // do_copy=false still allocates the source and its 32 KB read buffer
        RNP_OUTPUT_STRUCT(output);

        if(rnp_input_from_memory(&input, (uint8_t*)data,len,false) != RNP_SUCCESS)
            throw std::runtime_error("Cannot create input memory structure");

        if(rnp_output_to_memory(&output,0) != RNP_SUCCESS)
            throw std::runtime_error("Cannot create output structure");

        if(!encryptData(key_id,false,input,output))
            return false;

        uint8_t *buf=nullptr;
        size_t size=0;

        rnp_output_memory_get_buf(output,&buf,&size,false);

        if(size > *encrypted_data_len)
            throw std::runtime_error("Cannot encrypt because output data length exceeds buffer size ("+RsUtil::NumberToString(size)+">"+RsUtil::NumberToString(*encrypted_data_len));

        *encrypted_data_len = size;
        memcpy(encrypted_data,buf,size);

        return true;
    }
    catch(std::exception& e)
    {
        RS_ERR("Encryption failed with key " + key_id.toStdString() + ": "+e.what());
        return false;
    }
}

bool RNPPGPHandler::decryptDataBin(const RsPgpId& key_id,const void *encrypted_data, const uint32_t encrypted_len, unsigned char *data, unsigned int *data_len)
{
    std::string passwd;
    if(!getCheckedPassphrase(key_id, passwd))
        return false;

    RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    /* set the password provider */
    GivenPassphraseProvider provider(mRnpFfi, this, passwd);

    /* create file input and memory output objects for the encrypted message and decrypted messages */

    RNP_INPUT_STRUCT(input);
    RNP_OUTPUT_STRUCT(output);

    try
    {
        if (rnp_input_from_memory(&input, (uint8_t*)encrypted_data,encrypted_len,false) != RNP_SUCCESS)
            throw std::runtime_error("cannot read input encrypted data") ;

        if (rnp_output_to_memory(&output,0) != RNP_SUCCESS)
            throw std::runtime_error("cannot create output decrypted data structure") ;

        if (rnp_decrypt(mRnpFfi, input, output) != RNP_SUCCESS)
            throw std::runtime_error("decryption failed.");

        uint8_t *output_buf = nullptr;
        size_t output_len = 0;

        /* get the decrypted message from the output structure */
        if (rnp_output_memory_get_buf(output, &output_buf, &output_len, false) != RNP_SUCCESS)
            throw std::runtime_error("decryption failed.");

        if(output_len > *data_len)
            throw std::runtime_error("Decrypted data is too large for the supplied buffer (" + RsUtil::NumberToString(output_len) + " vs. " + RsUtil::NumberToString(*data_len) + " bytes).");

        memcpy(data,output_buf,output_len);
        *data_len = output_len;
        return true;
    }
    catch(std::exception& e)
    {
        RsErr() << "DecryptMemory: ERROR: " << e.what() ;
        return false;
    }
}

bool RNPPGPHandler::decryptTextFromFile(const RsPgpId& key_id,std::string& text,const std::string& inputfile)
{
    std::string passwd;
    if(!getCheckedPassphrase(key_id, passwd))
        return false;

    RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    /* set the password provider */
    GivenPassphraseProvider provider(mRnpFfi, this, passwd);

    /* create file input and memory output objects for the encrypted message and decrypted
     * message */

    RNP_INPUT_STRUCT(input);
    RNP_OUTPUT_STRUCT(output);

    try
    {
        if (rnp_input_from_path(&input, inputfile.c_str()) != RNP_SUCCESS)
            throw std::runtime_error("cannot read input file to decrypt \"" + inputfile + "\"") ;

        if (rnp_output_to_memory(&output,0) != RNP_SUCCESS)
            throw std::runtime_error("cannot create output decrypted data structure") ;

        if (rnp_decrypt(mRnpFfi, input, output) != RNP_SUCCESS)
            throw std::runtime_error("decryption failed.");

        uint8_t *output_buf = nullptr;
        size_t output_len = 0;

        /* get the decrypted message from the output structure */
        if (rnp_output_memory_get_buf(output, &output_buf, &output_len, false) != RNP_SUCCESS)
            throw std::runtime_error("decryption failed.");

        text = std::string((char *)output_buf,output_len);
        return true;
    }
    catch(std::exception& e)
    {
        RsErr() << "DecryptMemory: ERROR: " << e.what() ;
        return false;
    }
}

bool RNPPGPHandler::SignDataBin(const RsPgpId& id,const void *data, const uint32_t len,
                                unsigned char *sign, unsigned int *signlen,
                                bool /* use_raw_signature */, std::string /* reason = "" */)
{
    std::string passwd;
    if(!getCheckedPassphrase(id, passwd))
        return false;

    RS_STACK_MUTEX(pgphandlerMtx);

    try
    {
        GivenPassphraseProvider provider(mRnpFfi, this, passwd);

        RNP_INPUT_STRUCT(data_input);
        RNP_OUTPUT_STRUCT(signature_output);
        RNP_OP_SIGN_STRUCT(signature);

        if(rnp_input_from_memory(&data_input, (uint8_t *) data, len, false) != RNP_SUCCESS)
            throw std::runtime_error("failed to create input object\n");

        if (rnp_output_to_memory(&signature_output, 0) != RNP_SUCCESS)
            throw std::runtime_error("failed to create output object");

        // initialize and configure signature parameters

        if(rnp_op_sign_detached_create(&signature, mRnpFfi, data_input, signature_output) != RNP_SUCCESS)
            throw std::runtime_error("failed to create sign operation");

        /* armor, file name, compression */
        rnp_op_sign_set_armor(signature, false);
        rnp_op_sign_set_file_mtime(signature, (uint32_t) time(NULL));
        rnp_op_sign_set_compression(signature, "ZIP", 6);
        rnp_op_sign_set_creation_time(signature, (uint32_t) time(NULL));   // now
        rnp_op_sign_set_expiration_time(signature, 0);				       // 0 = never expires
        rnp_op_sign_set_hash(signature, RNP_ALGNAME_SHA256);

        // now add signatures. First locate the signing key, then add and setup signature

        RNP_KEY_HANDLE_STRUCT(key);

        if (!locateKeyById(mRnpFfi, id, &key))
            throw std::runtime_error("failed to locate signing key " + id.toStdString());

        // we do not need pointer to the signature so passing NULL as the last parameter

        if (rnp_op_sign_add_signature(signature, key, nullptr) != RNP_SUCCESS)
            throw std::runtime_error("failed to add signature for key " + id.toStdString());

        // Finally do signing

        if (rnp_op_sign_execute(signature) != RNP_SUCCESS)
            throw std::runtime_error("failed to sign");

        // Now get the result

        uint8_t *output_buf = nullptr;
        size_t output_len = 0;

        /* get the decrypted message from the output structure */
        if (rnp_output_memory_get_buf(signature_output, &output_buf, &output_len, false) != RNP_SUCCESS)
            throw std::runtime_error("Cannot retrieve signature data.");

        if(output_len > *signlen)
            throw std::runtime_error("Decrypted data is too large for the supplied buffer (" + RsUtil::NumberToString(output_len) + " vs. " + RsUtil::NumberToString(*signlen) + " bytes).");

        memcpy(sign,output_buf,output_len);
        *signlen = output_len;

#ifdef DEBUG_RNP
        RsErr() << "Signed with key " << id.toStdString() << ", length " << std::dec << *signlen << ", literal data length = " << len ;
        RsErr() << "Signature body: " << RsUtil::BinToHex((unsigned char *)data,len);
        RsErr() << "Data: " << RsUtil::BinToHex( (unsigned char *)sign,*signlen) ;
        RsErr() ;
#endif
        return true ;
    }
    catch (std::exception& e)
    {
        RsErr() << __PRETTY_FUNCTION__ << ": ERROR" ;
        RsErr() << "Signature failed: " << e.what();
        return false;
    }
}

bool RNPPGPHandler::privateSignCertificate(const RsPgpId& ownId,const RsPgpId& id_of_key_to_sign)
{
	std::string passwd;
	if(!getCheckedPassphrase(ownId, passwd))
		return false;

	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    try
    {
        RNP_KEY_HANDLE_STRUCT(signed_key);
        RNP_KEY_HANDLE_STRUCT(signer_key);
        RNP_UID_HANDLE_STRUCT(signed_key_uid);
        RNP_SIGNATURE_HANDLE_STRUCT(signature_handle);

        GivenPassphraseProvider provider(mRnpFfi, this, passwd);

        if(!locateKeyById(mRnpFfi,id_of_key_to_sign,&signed_key))
            throw std::runtime_error("Key not found: "+id_of_key_to_sign.toStdString());

        if(!locateKeyById(mRnpFfi,ownId,&signer_key))
            throw std::runtime_error("Key not found: "+id_of_key_to_sign.toStdString());

        if(rnp_key_direct_signature_create(signer_key,signed_key, &signature_handle) != RNP_SUCCESS)
            throw std::runtime_error("Adding signature failed.");

        if(rnp_key_signature_sign(signature_handle) != RNP_SUCCESS)
            throw std::runtime_error("Creating signature failed.");

        initCertificateInfo(signed_key);	// update signatures
        _pubring_changed = true;
        _public_keyring_map[id_of_key_to_sign]._flags |= PGPCertificateInfo::PGP_CERTIFICATE_FLAG_HAS_OWN_SIGNATURE ;
        return true;
    }
    catch(std::exception& e)
    {
        RS_ERR(std::string("ERROR: Signature failed: ") + e.what());
        return false;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The profile key and RetroShare 0.6.7.x
//
// librnp writes the issuer fingerprint (subpacket 33) in every signature it makes, so also in the self-signature of
// a key it generates. OpenPGP-SDK before 2024-08, the one of RetroShare 0.6.7 to 0.6.7.3, refuses a key whose
// signature has a subpacket it does not know: the certificate of such a profile is "not valid" there. The key can
// be given the same self-signature without that subpacket: the hashed part is copied as it is but for subpacket 33
// and signed again with the secret key, here with OpenSSL since librnp cannot leave the subpacket out.
// ---------------------------------------------------------------------------------------------------------------

namespace
{
typedef std::vector<uint8_t> Bytes;

void put(Bytes& out,const Bytes& b)                { out.insert(out.end(),b.begin(),b.end()); }
void put16(Bytes& out,uint32_t v)                  { out.push_back(v >> 8); out.push_back(v); }
void put32(Bytes& out,uint32_t v)                  { put16(out,v >> 16); put16(out,v & 0xffff); }

void putLength(Bytes& out,size_t len)               // new format lengths, also those of the signature subpackets
{
    if(len < 192)
        out.push_back(len);
    else if(len < 8384)
    {
        out.push_back(192 + ((len - 192) >> 8));
        out.push_back((len - 192) & 0xff);
    }
    else
    {
        out.push_back(0xff);
        put32(out,len);
    }
}
void putPacket(Bytes& out,uint8_t tag,const Bytes& body)
{
    out.push_back(0xc0 | tag);
    putLength(out,body.size());
    put(out,body);
}

struct PgpPacket
{
    uint8_t tag = 0;
    const uint8_t *start = nullptr;                 // the packet with its header
    const uint8_t *body = nullptr;
    size_t length = 0;                              // of the body
};

// The packet at p, old or new header with a definite length; p moves after it.
bool readPacket(const uint8_t *& p,const uint8_t *end,PgpPacket& pk)
{
    if(p >= end || !(*p & 0x80))
        return false;

    pk.start = p;
    const uint8_t first = *p++;
    size_t len = 0;

    if(first & 0x40)
    {
        pk.tag = first & 0x3f;
        if(p >= end)
            return false;
        const uint8_t l = *p++;
        if(l < 192)
            len = l;
        else if(l < 224)
        {
            if(p >= end)
                return false;
            len = ((size_t(l) - 192) << 8) + *p++ + 192;
        }
        else if(l == 255)
        {
            if(end - p < 4)
                return false;
            len = (size_t(p[0]) << 24) | (size_t(p[1]) << 16) | (size_t(p[2]) << 8) | p[3];
            p += 4;
        }
        else
            return false;                           // partial lengths: not in a key
    }
    else
    {
        pk.tag = (first >> 2) & 0x0f;
        if((first & 3) == 3)
            return false;                           // length not given
        const int n = 1 << (first & 3);
        if(end - p < n)
            return false;
        for(int i = 0; i < n; ++i)
            len = (len << 8) | *p++;
    }
    if(size_t(end - p) < len)
        return false;

    pk.body = p;
    pk.length = len;
    p += len;
    return true;
}

bool readMpi(const uint8_t *& p,const uint8_t *end,BIGNUM *& n)
{
    if(end - p < 2)
        return false;
    const size_t bytes = (((size_t(p[0]) << 8) | p[1]) + 7) / 8;
    if(size_t(end - p) < 2 + bytes)
        return false;
    n = BN_bin2bn(p + 2,bytes,nullptr);
    p += 2 + bytes;
    return n != nullptr;
}

// The hashed subpackets of a version 4 signature packet.
bool hashedSubpackets(const PgpPacket& sig,const uint8_t *& area,size_t& len)
{
    if(sig.tag != 2 || sig.length < 6 || sig.body[0] != 4)
        return false;
    len = (size_t(sig.body[4]) << 8) | sig.body[5];
    if(sig.length < 6 + len)
        return false;
    area = sig.body + 6;
    return true;
}

// Goes through subpackets; those of another type than `without` are copied to out (when given). found: one of
// type `without` was met.
bool copySubpackets(const uint8_t *area,size_t len,uint8_t without,Bytes *out,bool& found)
{
    const uint8_t *p = area,*end = area + len;
    found = false;

    while(p < end)
    {
        const uint8_t *start = p;
        size_t l = *p++;
        if(l >= 192 && l < 255)
        {
            if(p >= end)
                return false;
            l = ((l - 192) << 8) + *p++ + 192;
        }
        else if(l == 255)
        {
            if(end - p < 4)
                return false;
            l = (size_t(p[0]) << 24) | (size_t(p[1]) << 16) | (size_t(p[2]) << 8) | p[3];
            p += 4;
        }
        if(l == 0 || size_t(end - p) < l)
            return false;

        const uint8_t type = *p & 0x7f;
        p += l;

        if(type == without)
            found = true;
        else if(out)
            out->insert(out->end(),start,p);
    }
    return true;
}

const uint8_t ISSUER_FINGERPRINT = 33;
const uint8_t ISSUER_KEY_ID      = 16;

bool outputBytes(rnp_output_t output,Bytes& bytes)
{
    uint8_t *buf = nullptr;
    size_t len = 0;
    if(rnp_output_memory_get_buf(output,&buf,&len,false) != RNP_SUCCESS || !buf)
        return false;
    bytes.assign(buf,buf + len);
    return true;
}

// The only self-signature of the only user id of a key: the signature packet, and its handle when asked (the
// caller destroys it). Keys RetroShare makes have exactly that; anything else is left alone.
bool onlySelfSignature(rnp_key_handle_t key,Bytes& packet,rnp_signature_handle_t *handle,std::string& error_string)
{
    size_t uids = 0;
    if(rnp_key_get_uid_count(key,&uids) != RNP_SUCCESS || uids != 1)
    {
        error_string = "The key does not have exactly one user id.";
        return false;
    }
    RNP_UID_HANDLE_STRUCT(uid);
    RNP_BUFFER_STRUCT(key_id);
    size_t signatures = 0;

    if(rnp_key_get_uid_handle_at(key,0,&uid) != RNP_SUCCESS || rnp_uid_get_signature_count(uid,&signatures) != RNP_SUCCESS
            || rnp_key_get_keyid(key,&key_id) != RNP_SUCCESS)
    {
        error_string = "Cannot read the signatures of the key.";
        return false;
    }

    int found = 0;
    for(size_t i = 0; i < signatures; ++i)
    {
        RNP_SIGNATURE_HANDLE_STRUCT(sig);
        RNP_BUFFER_STRUCT(signer);
        RNP_OUTPUT_STRUCT(output);

        if(rnp_uid_get_signature_at(uid,i,&sig) != RNP_SUCCESS)
            continue;
        if(rnp_signature_get_keyid(sig,&signer) != RNP_SUCCESS || !signer || strcmp(signer,key_id) != 0)
            continue;                               // a friend's certification

        if(++found > 1)
            break;
        if(rnp_output_to_memory(&output,0) != RNP_SUCCESS || rnp_signature_export(sig,output,0) != RNP_SUCCESS
                || !outputBytes(output,packet))
        {
            error_string = "Cannot read the signature of the key.";
            return false;
        }
        if(handle)
        {
            *handle = sig;
            sig = nullptr;                          // kept by the caller
        }
    }
    if(found != 1)
    {
        error_string = "The key does not have exactly one signature of its own.";
        return false;
    }
    return true;
}

// The public key packet and the user id packet of a key, as librnp exports them.
bool keyAndUserIdPackets(rnp_key_handle_t key,Bytes& exported,PgpPacket& key_packet,PgpPacket& uid_packet)
{
    RNP_OUTPUT_STRUCT(output);

    if(rnp_output_to_memory(&output,0) != RNP_SUCCESS || rnp_key_export(key,output,RNP_KEY_EXPORT_PUBLIC) != RNP_SUCCESS
            || !outputBytes(output,exported))
        return false;

    const uint8_t *p = exported.data(),*end = p + exported.size();

    return readPacket(p,end,key_packet) && key_packet.tag == 6 && readPacket(p,end,uid_packet) && uid_packet.tag == 13;
}
}

std::string RNPPGPHandler::originalSelfSignaturePath(const RsPgpId& id) const
{
    return _pubring_path + "." + id.toStdString() + ".original-self-signature";
}

uint32_t RNPPGPHandler::keyOldVersionsState(const RsPgpId& id) const
{
    RS_STACK_MUTEX(pgphandlerMtx);

    RNP_KEY_HANDLE_STRUCT(key);
    Bytes packet;
    std::string error;
    PgpPacket sig;
    const uint8_t *area = nullptr;
    size_t area_len = 0;
    bool has_fingerprint = false;

    if(rnp_locate_key(mRnpFfi,RNP_IDENTIFIER_KEYID,id.toStdString().c_str(),&key) != RNP_SUCCESS || !key
            || !onlySelfSignature(key,packet,nullptr,error))
        return RS_PROFILE_KEY_OLD_VERSIONS_READABLE;      // nothing we would change

    const uint8_t *p = packet.data();
    if(!readPacket(p,p + packet.size(),sig) || !hashedSubpackets(sig,area,area_len)
            || !copySubpackets(area,area_len,ISSUER_FINGERPRINT,nullptr,has_fingerprint))
        return RS_PROFILE_KEY_OLD_VERSIONS_READABLE;

    if(has_fingerprint)
        return RS_PROFILE_KEY_OLD_VERSIONS_NOT_READABLE;

    return RsDirUtil::fileExists(originalSelfSignaturePath(id)) ? RS_PROFILE_KEY_OLD_VERSIONS_MADE_READABLE
                                                                 : RS_PROFILE_KEY_OLD_VERSIONS_READABLE;
}

// Replaces the self-signature of the key by the one of `block` (public key, user id, signature), checks the key and
// writes both keyrings. On a failure before the keyrings are written, the key gets `rollback` back.
bool RNPPGPHandler::locked_replaceSelfSignature(const RsPgpId& id,const std::vector<uint8_t>& block,bool expect_fingerprint,
                                                const std::vector<uint8_t>& rollback,std::string& error_string)
{
    const auto import = [this](const Bytes& b)
    {
        RNP_INPUT_STRUCT(input);
        return rnp_input_from_memory(&input,b.data(),b.size(),false) == RNP_SUCCESS
            && rnp_import_keys(mRnpFfi,input,RNP_LOAD_SAVE_PUBLIC_KEYS,nullptr) == RNP_SUCCESS;
    };
    const auto remove = [this,&id](std::string& err)
    {
        RNP_KEY_HANDLE_STRUCT(key);
        RNP_SIGNATURE_HANDLE_STRUCT(sig);
        Bytes packet;
        return rnp_locate_key(mRnpFfi,RNP_IDENTIFIER_KEYID,id.toStdString().c_str(),&key) == RNP_SUCCESS && key
            && onlySelfSignature(key,packet,&sig,err) && rnp_signature_remove(key,sig) == RNP_SUCCESS;
    };

    std::string err;
    if(!remove(err))
    {
        error_string = "Cannot remove the present signature of the key. " + err;
        return false;
    }

    bool ok = import(block);
    if(ok)
    {
        RNP_KEY_HANDLE_STRUCT(key);
        Bytes packet;
        PgpPacket sig;
        const uint8_t *area = nullptr;
        size_t area_len = 0;
        bool valid = false,has_fingerprint = false;

        ok =   rnp_locate_key(mRnpFfi,RNP_IDENTIFIER_KEYID,id.toStdString().c_str(),&key) == RNP_SUCCESS && key
            && rnp_key_is_valid(key,&valid) == RNP_SUCCESS && valid
            && onlySelfSignature(key,packet,nullptr,err);

        const uint8_t *p = packet.data();
        ok = ok && readPacket(p,p + packet.size(),sig) && hashedSubpackets(sig,area,area_len)
                && copySubpackets(area,area_len,ISSUER_FINGERPRINT,nullptr,has_fingerprint)
                && has_fingerprint == expect_fingerprint;

        if(ok)
            initCertificateInfo(key);
    }
    if(!ok)
    {
        std::string ignored;
        remove(ignored);                            // whatever the failed import left
        if(!import(rollback))
            RsErr() << "PGP key " << id << ": the signature it had could not be put back in memory. The keyring files were not written: restart to get the key back.";
        error_string = "The key was not valid with the new signature. Nothing was changed.";
        return false;
    }

    // Both keyrings hold the signature. The public one is written here and not by syncDatabase(): the time of the
    // last write must follow, or the next sync would read the file and merge it into the keys in memory.
    const std::string tmp_secring = _secring_path + ".tmp",tmp_pubring = _pubring_path + ".tmp";

    if(   !locked_writeKeyringToDisk(true ,tmp_secring) || !RsDirUtil::renameFile(tmp_secring,_secring_path)
       || !locked_writeKeyringToDisk(false,tmp_pubring) || !RsDirUtil::renameFile(tmp_pubring,_pubring_path))
    {
        error_string = "Cannot write the keyring files. The key is changed in memory only; the copies made before are beside the keyring files.";
        return false;
    }
    _pubring_last_update_time = time(nullptr);
    _pubring_changed = false;
    return true;
}

bool RNPPGPHandler::makeKeyReadableByOldVersions(const RsPgpId& id,const std::string& passphrase,std::string& error_string)
{
    if(!RsDiscSpace::checkForDiscSpace(RS_PGP_DIRECTORY))
    {
        error_string = "Low disc space in the PGP directory.";
        return false;
    }
    RS_STACK_MUTEX(pgphandlerMtx);                  // lock access to PGP memory structures.
    RsStackFileLock flck(_pgp_lock_filename);       // lock access to PGP directory.

    // 1 - the key and the signature it has

    RNP_KEY_HANDLE_STRUCT(key);
    RNP_BUFFER_STRUCT(alg);
    bool secret = false;

    if(rnp_locate_key(mRnpFfi,RNP_IDENTIFIER_KEYID,id.toStdString().c_str(),&key) != RNP_SUCCESS || !key
            || rnp_key_have_secret(key,&secret) != RNP_SUCCESS || !secret)
    {
        error_string = "No secret key " + id.toStdString() + ".";
        return false;
    }
    if(rnp_key_get_alg(key,&alg) != RNP_SUCCESS || !alg || strcmp(alg,"RSA") != 0)
    {
        error_string = "Only an RSA key can be changed.";
        return false;
    }

    Bytes old_packet,exported;
    PgpPacket old_sig,key_packet,uid_packet;
    const uint8_t *area = nullptr;
    size_t area_len = 0;
    bool has_fingerprint = false;
    Bytes hashed;

    if(!onlySelfSignature(key,old_packet,nullptr,error_string))
        return false;

    const uint8_t *p = old_packet.data();
    if(!readPacket(p,p + old_packet.size(),old_sig) || !hashedSubpackets(old_sig,area,area_len)
            || old_sig.body[2] != 1                 // signed with RSA
            || !copySubpackets(area,area_len,ISSUER_FINGERPRINT,&hashed,has_fingerprint))
    {
        error_string = "The signature of the key has a form that is not handled.";
        return false;
    }
    if(!has_fingerprint)
    {
        error_string = "RetroShare 0.6.7 already reads this key.";
        return false;
    }
    if(!keyAndUserIdPackets(key,exported,key_packet,uid_packet))
    {
        error_string = "Cannot read the key.";
        return false;
    }

    // 2 - the secret numbers, from a copy of the key opened with the password in a keyring of its own: the key of
    //     the profile keeps its protection as it is

    struct Secret
    {
        RSA *rsa = RSA_new();
        Bytes packet;
        ~Secret() { RSA_free(rsa); OPENSSL_cleanse(packet.data(),packet.size()); }
    } secret_key;
    {
        RNP_FFI_STRUCT(tmp_ffi);
        FFI_CREATE(tmp_ffi);

        RNP_OUTPUT_STRUCT(protected_output);
        RNP_OUTPUT_STRUCT(clear_output);
        RNP_INPUT_STRUCT(protected_input);
        RNP_KEY_HANDLE_STRUCT(tmp_key);
        Bytes protected_key;

        if(   rnp_output_to_memory(&protected_output,0) != RNP_SUCCESS
           || rnp_key_export(key,protected_output,RNP_KEY_EXPORT_SECRET) != RNP_SUCCESS
           || !outputBytes(protected_output,protected_key)
           || rnp_input_from_memory(&protected_input,protected_key.data(),protected_key.size(),false) != RNP_SUCCESS
           || rnp_import_keys(tmp_ffi,protected_input,RNP_LOAD_SAVE_SECRET_KEYS,nullptr) != RNP_SUCCESS
           || rnp_locate_key(tmp_ffi,RNP_IDENTIFIER_KEYID,id.toStdString().c_str(),&tmp_key) != RNP_SUCCESS || !tmp_key)
        {
            error_string = "Cannot copy the secret key.";
            return false;
        }
        if(rnp_key_unprotect(tmp_key,passphrase.c_str()) != RNP_SUCCESS)
        {
            error_string = "Wrong password.";
            return false;
        }
        if(   rnp_output_to_memory(&clear_output,0) != RNP_SUCCESS
           || rnp_key_export(tmp_key,clear_output,RNP_KEY_EXPORT_SECRET) != RNP_SUCCESS
           || !outputBytes(clear_output,secret_key.packet))
        {
            error_string = "Cannot read the secret key.";
            return false;
        }
        uint8_t *buf = nullptr;                     // librnp's own copy of the key in clear
        size_t len = 0;
        if(rnp_output_memory_get_buf(clear_output,&buf,&len,false) == RNP_SUCCESS && buf)
            OPENSSL_cleanse(buf,len);
    }
    {
        PgpPacket sk;
        const uint8_t *q = secret_key.packet.data();
        BIGNUM *n = nullptr,*e = nullptr,*d = nullptr;

        bool ok = secret_key.rsa && readPacket(q,q + secret_key.packet.size(),sk) && sk.tag == 5 && sk.length > 6
               && sk.body[0] == 4 && sk.body[5] == 1;
        const uint8_t *b = sk.body + 6,*end = sk.body + sk.length;

        ok = ok && readMpi(b,end,n) && readMpi(b,end,e) && b < end && *b++ == 0 && readMpi(b,end,d);

        if(!ok || !RSA_set0_key(secret_key.rsa,n,e,d))
        {
            BN_free(n); BN_free(e); BN_clear_free(d);
            error_string = "The secret key has a form that is not handled.";
            return false;
        }
    }

    // 3 - the same signature without the issuer fingerprint

    Bytes sig{4,old_sig.body[1],1,8};               // version 4, the same type, RSA, SHA256
    put16(sig,hashed.size());
    put(sig,hashed);

    Bytes for_hash;
    for_hash.push_back(0x99); put16(for_hash,key_packet.length);
    for_hash.insert(for_hash.end(),key_packet.body,key_packet.body + key_packet.length);
    for_hash.push_back(0xb4); put32(for_hash,uid_packet.length);
    for_hash.insert(for_hash.end(),uid_packet.body,uid_packet.body + uid_packet.length);
    put(for_hash,sig);
    for_hash.push_back(4); for_hash.push_back(0xff); put32(for_hash,sig.size());

    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256(for_hash.data(),for_hash.size(),digest);

    Bytes signature(RSA_size(secret_key.rsa));
    unsigned int signature_length = 0;

    if(!RSA_sign(NID_sha256,digest,sizeof(digest),signature.data(),&signature_length,secret_key.rsa))
    {
        error_string = "Cannot sign the key.";
        return false;
    }
    size_t zeros = 0;
    while(zeros < signature_length && signature[zeros] == 0)
        ++zeros;

    uint8_t fingerprint[SHA_DIGEST_LENGTH];         // of the key: its last 8 bytes are the key id
    {
        Bytes k;
        k.push_back(0x99); put16(k,key_packet.length);
        k.insert(k.end(),key_packet.body,key_packet.body + key_packet.length);
        SHA1(k.data(),k.size(),fingerprint);
    }
    Bytes unhashed;
    putLength(unhashed,9); unhashed.push_back(ISSUER_KEY_ID);
    unhashed.insert(unhashed.end(),fingerprint + SHA_DIGEST_LENGTH - 8,fingerprint + SHA_DIGEST_LENGTH);

    put16(sig,unhashed.size());
    put(sig,unhashed);
    sig.push_back(digest[0]); sig.push_back(digest[1]);
    {
        BIGNUM *s = BN_bin2bn(signature.data() + zeros,signature_length - zeros,nullptr);
        put16(sig,s ? BN_num_bits(s) : 0);
        BN_free(s);
    }
    sig.insert(sig.end(),signature.begin() + zeros,signature.begin() + signature_length);

    const Bytes head(key_packet.start,uid_packet.body + uid_packet.length);    // key and user id packets

    Bytes block(head),rollback(head);
    putPacket(block,2,sig);
    put(rollback,old_packet);

    // 4 - the new key is checked in a keyring of its own before the profile's key is touched

    {
        RNP_FFI_STRUCT(check_ffi);
        FFI_CREATE(check_ffi);
        RNP_INPUT_STRUCT(input);
        RNP_KEY_HANDLE_STRUCT(check_key);
        bool valid = false;

        if(   rnp_input_from_memory(&input,block.data(),block.size(),false) != RNP_SUCCESS
           || rnp_import_keys(check_ffi,input,RNP_LOAD_SAVE_PUBLIC_KEYS,nullptr) != RNP_SUCCESS
           || rnp_locate_key(check_ffi,RNP_IDENTIFIER_KEYID,id.toStdString().c_str(),&check_key) != RNP_SUCCESS || !check_key
           || rnp_key_is_valid(check_key,&valid) != RNP_SUCCESS || !valid)
        {
            error_string = "The new signature of the key is not valid. Nothing was changed.";
            return false;
        }
    }

    // 5 - copies: both keyring files, and the signature the key had (kept when one is already there: it is the
    //     original one)

    const std::string original = originalSelfSignaturePath(id);

    if(   !RsDirUtil::copyFile(_pubring_path,_pubring_path + ".before-0.6.7-option")
       || !RsDirUtil::copyFile(_secring_path,_secring_path + ".before-0.6.7-option"))
    {
        error_string = "Cannot copy the keyring files. Nothing was changed.";
        return false;
    }
    if(!RsDirUtil::fileExists(original))
    {
        FILE *f = RsDirUtil::rs_fopen(original.c_str(),"wb");
        const bool written = f && fwrite(old_packet.data(),1,old_packet.size(),f) == old_packet.size();
        if(f)
            fclose(f);
        if(!written)
        {
            remove(original.c_str());
            error_string = "Cannot keep the present signature of the key. Nothing was changed.";
            return false;
        }
    }

    // 6 - the profile's key

    return locked_replaceSelfSignature(id,block,false,rollback,error_string);
}

bool RNPPGPHandler::restoreKeySelfSignature(const RsPgpId& id,std::string& error_string)
{
    RS_STACK_MUTEX(pgphandlerMtx);                  // lock access to PGP memory structures.
    RsStackFileLock flck(_pgp_lock_filename);       // lock access to PGP directory.

    const std::string original = originalSelfSignaturePath(id);

    Bytes old_packet;
    {
        FILE *f = RsDirUtil::rs_fopen(original.c_str(),"rb");
        if(!f)
        {
            error_string = "No original signature was kept for this key.";
            return false;
        }
        uint8_t buf[4096];
        size_t n;
        while((n = fread(buf,1,sizeof(buf),f)) > 0 && old_packet.size() < 65536)
            old_packet.insert(old_packet.end(),buf,buf + n);
        fclose(f);
    }

    RNP_KEY_HANDLE_STRUCT(key);
    Bytes present_packet,exported;
    PgpPacket key_packet,uid_packet;

    if(rnp_locate_key(mRnpFfi,RNP_IDENTIFIER_KEYID,id.toStdString().c_str(),&key) != RNP_SUCCESS || !key
            || !onlySelfSignature(key,present_packet,nullptr,error_string)
            || !keyAndUserIdPackets(key,exported,key_packet,uid_packet))
    {
        if(error_string.empty())
            error_string = "Cannot read the key.";
        return false;
    }
    const Bytes head(key_packet.start,uid_packet.body + uid_packet.length);

    Bytes block(head),rollback(head);
    put(block,old_packet);
    put(rollback,present_packet);

    if(!locked_replaceSelfSignature(id,block,true,rollback,error_string))
        return false;

    remove(original.c_str());
    return true;
}

bool RNPPGPHandler::getKeyFingerprint(const RsPgpId& id, RsPgpFingerprint& fp) const
{
	RS_STACK_MUTEX(pgphandlerMtx);

    // The certificate info of a keyring key keeps its fingerprint. RNP finds a key by its id by walking the
    // whole keyring, and p3IdService asks for the fingerprint of every key in a row: thousands of walks while
    // the mutex is taken and released in a tight loop, which kept the GUI waiting for it close to a second.
    auto it = _public_keyring_map.find(id);
    if(it != _public_keyring_map.end() && !it->second._fpr.isNull())
    {
        fp = it->second._fpr;
        return true;
    }

    RNP_KEY_HANDLE_STRUCT(key);

    if(!locateKeyById(mRnpFfi,id,&key))
    {
        RS_ERR("Cannot find key "+id.toStdString());
        return false;
    }
    RNP_BUFFER_STRUCT(buf);
    if(rnp_key_get_fprint(key,&buf)!=RNP_SUCCESS)
    {
        RS_ERR("Cannot extract fingerprint from key "+id.toStdString());
        return false;
    }

    fp = RsPgpFingerprint(buf);
    return true;
}

bool RNPPGPHandler::VerifySignBin(const void *literal_data, uint32_t literal_data_length, unsigned char *sign, unsigned int sign_len, const RsPgpFingerprint& key_fingerprint)
{
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.

    RNP_OP_VERIFY_SIGNATURE_STRUCT(sig);
    RNP_OP_VERIFY_STRUCT          (verify);
    RNP_INPUT_STRUCT              (literal_data_input);
    RNP_INPUT_STRUCT              (signature_input);
    RNP_KEY_HANDLE_STRUCT         (key);
    RNP_BUFFER_STRUCT             (keyid);
    RNP_BUFFER_STRUCT             (key_fprint);

    rnp_result_t              sigstatus = RNP_SUCCESS;

    bool signature_verification_result = false;

    locked_timeStampKey(pgpIdFromFingerprint(key_fingerprint));

    try
    {
        if(rnp_input_from_memory(&literal_data_input,(uint8_t*)literal_data,literal_data_length,false))
            throw std::runtime_error("Cannot initialize input data");

        if(rnp_input_from_memory(&signature_input,(uint8_t*)sign,sign_len,false))
            throw std::runtime_error("Cannot initialize signature data");

        if(rnp_op_verify_detached_create(&verify, mRnpFfi, literal_data_input, signature_input) != RNP_SUCCESS)
            throw std::runtime_error("Cannot initialize signature verification structure");

        if (rnp_op_verify_execute(verify) != RNP_SUCCESS)
            throw std::runtime_error("failed to execute verification operation");

        size_t sigcount=0;

        /* now check signatures and get some info about them */
        if (rnp_op_verify_get_signature_count(verify, &sigcount) != RNP_SUCCESS)
            throw std::runtime_error("failed to get signature count");

        if(sigcount != 1)
            throw std::runtime_error("ERROR: expected a single signature. Got "+RsUtil::NumberToString(sigcount));

        if (rnp_op_verify_get_signature_at(verify, 0, &sig) != RNP_SUCCESS)
            throw std::runtime_error("failed to get signature result ");

        if (rnp_op_verify_signature_get_key(sig, &key) != RNP_SUCCESS)
            throw std::runtime_error("failed to get signature result key");

        if (rnp_key_get_keyid(key, &keyid) != RNP_SUCCESS)
            throw std::runtime_error("failed to get signature result key id");

        sigstatus = rnp_op_verify_signature_get_status(sig);

        switch(sigstatus)
        {
        case RNP_SUCCESS :                 break;
        case RNP_ERROR_SIGNATURE_EXPIRED : throw std::runtime_error("Signature expired");
        case RNP_ERROR_KEY_NOT_FOUND : 	   throw std::runtime_error("key to verify signature was not available");
        default:
        case RNP_ERROR_SIGNATURE_INVALID : throw std::runtime_error("unmatched signature");
        }

        if(rnp_key_get_fprint(key, &key_fprint) != RNP_SUCCESS)
            throw std::runtime_error("Cannot extract fingerprint from signing key.");

        RsPgpFingerprint signer_fprint(key_fprint);
        signature_verification_result = (sigstatus == RNP_SUCCESS) && (signer_fprint == key_fingerprint);

        RsInfo() << "Status for signature by key " << key_fingerprint.toStdString() << ": found key " << signer_fprint.toStdString() << " in keyring. Status = " << (int)signature_verification_result;

        return signature_verification_result;
    }
    catch(std::exception& e)
    {
        RsErr() << "Signature verification failed: " << e.what() ;
        return false;
    }
}


#ifdef TO_REMOVE
bool OpenPGPSDKHandler::mergeKeySignatures(ops_keydata_t *dst,const ops_keydata_t *src)
{
	// First sort all signatures into lists to see which is new, which is not new

#ifdef DEBUG_PGPHANDLER
    RsErr() << "Merging signatures for key " << RsPgpId(dst->key_id).toStdString() ;
#endif
	std::set<ops_packet_t> dst_packets ;

	for(uint32_t i=0;i<dst->npackets;++i) dst_packets.insert(dst->packets[i]) ;

	std::set<ops_packet_t> to_add ;

	for(uint32_t i=0;i<src->npackets;++i) 
		if(dst_packets.find(src->packets[i]) == dst_packets.end())
		{
			uint8_t tag ;
			uint32_t length ;
			unsigned char *tmp_data = src->packets[i].raw ; // put it in a tmp variable because read_packetHeader() will modify it!!

			PGPKeyParser::read_packetHeader(tmp_data,src->packets[i].raw + src->packets[i].length,tag,length) ;

			if(tag == PGPKeyParser::PGP_PACKET_TAG_SIGNATURE)
				to_add.insert(src->packets[i]) ;
#ifdef DEBUG_PGPHANDLER
			else
                RsErr() << "  Packet with tag 0x" << std::hex << (int)(src->packets[i].raw[0]) << std::dec << " not merged, because it is not a signature." ;
#endif
		}

	for(std::set<ops_packet_t>::const_iterator it(to_add.begin());it!=to_add.end();++it)
	{
#ifdef DEBUG_PGPHANDLER
        RsErr() << "  Adding packet with tag 0x" << std::hex << (int)(*it).raw[0] << std::dec ;
#endif
		ops_add_packet_to_keydata(dst,&*it) ;
	}
	return to_add.size() > 0 ;
}
#endif

// Writes a keyring to a temporary file and puts it in place once it is on the
// disk, the previous file kept as a backup.
bool RNPPGPHandler::locked_saveKeyring(bool secret)
{
    const std::string& path(secret ? _secring_path : _pubring_path);
    const std::string tmp_file = path + ".tmp";

    if(!locked_writeKeyringToDisk(secret, tmp_file))
        return false;

    return replaceFileKeepingBackup(tmp_file, path);
}

// Imports a keyring file. One that cannot be read, or that gives no key
// although it is not empty (zeros left by a hard stop of the machine), is
// replaced by its backup when the backup can be read.
bool RNPPGPHandler::locked_importKeyring(const std::string& path, uint32_t flags)
{
    if(locked_importKeyringFile(path, flags))
        return true;

    const std::string bak = path + ".bak";

    if(!RsDirUtil::fileExists(bak) || !locked_importKeyringFile(bak, flags))
        return false;

    RsWarn() << "RNP-PGPHandler: keyring " << path << " unreadable, its backup was loaded";

    if(!restoreFromBackup(path))
        RsErr() << "RNP-PGPHandler: could not copy " << bak << " over " << path;

    return true;
}

bool RNPPGPHandler::locked_importKeyringFile(const std::string& path, uint32_t flags)
{
    uint64_t size = 0;

    if(!RsDirUtil::checkFile(path, size))
        return false;

    const bool secret = flags & RNP_LOAD_SAVE_SECRET_KEYS;
    auto count = [this, secret]()
    {
        size_t n = 0;
        if(secret)
            rnp_get_secret_key_count(mRnpFfi, &n);
        else
            rnp_get_public_key_count(mRnpFfi, &n);
        return n;
    };
    const size_t before = count();

    RNP_INPUT_STRUCT(keyfile);

    if(rnp_input_from_path(&keyfile, path.c_str()) != RNP_SUCCESS)
        return false;

    if(rnp_import_keys(mRnpFfi, keyfile, flags | RNP_LOAD_SAVE_PERMISSIVE, nullptr) != RNP_SUCCESS)
        return false;

    // a file that is not empty must give keys
    return size == 0 || count() > before;
}

bool RNPPGPHandler::locked_writeKeyringToDisk(bool secret, const std::string& keyring_file)
{
    RNP_OUTPUT_STRUCT(keyring_output);

    /* create file output object and save public keyring with generated keys, overwriting
     * previous file if any. You may use rnp_output_to_memory() here as well. */

    if (rnp_output_to_path(&keyring_output, keyring_file.c_str()) != RNP_SUCCESS)
    {
        RsErr() << "failed to initialize keyring writing structure" ;
        return false;
    }
    if (rnp_save_keys(mRnpFfi, "GPG", keyring_output, secret?RNP_LOAD_SAVE_SECRET_KEYS:RNP_LOAD_SAVE_PUBLIC_KEYS) != RNP_SUCCESS)
    {
        RsErr() << "failed to save keyring" ;
        return false;
    }
    if(!secret)
        _new_public_keys.clear();	// the file has every key now
    return true;
}

bool RNPPGPHandler::locked_serialiseKeyring(bool secret, std::string& data)
{
    RNP_OUTPUT_STRUCT(keyring_output);

    data.clear();

    if (rnp_output_to_memory(&keyring_output, 0) != RNP_SUCCESS)
    {
        RsErr() << "failed to initialize keyring serialising structure" ;
        return false;
    }
    if (rnp_save_keys(mRnpFfi, "GPG", keyring_output, secret?RNP_LOAD_SAVE_SECRET_KEYS:RNP_LOAD_SAVE_PUBLIC_KEYS) != RNP_SUCCESS)
    {
        RsErr() << "failed to serialise keyring" ;
        return false;
    }

    uint8_t *buf = nullptr;
    size_t size = 0;

    // The buffer belongs to keyring_output, which is released when this function returns: copy it.
    if (rnp_output_memory_get_buf(keyring_output, &buf, &size, false) != RNP_SUCCESS || buf == nullptr || size == 0)
    {
        RsErr() << "failed to get the serialised keyring" ;
        return false;
    }
    data.assign((const char*)buf, size);

    if(!secret)
        _new_public_keys.clear();	// the caller writes every key
    return true;
}

bool RNPPGPHandler::locked_serialiseNewKeys(std::string& data)
{
    data.clear();

    if(_new_public_keys.empty())
        return false;

    std::set<RsPgpId> keys;
    keys.swap(_new_public_keys);

    // On any failure the whole keyring is saved at the next sync instead: no key is lost.

    RNP_OUTPUT_STRUCT(keys_output);

    if (rnp_output_to_memory(&keys_output, 0) != RNP_SUCCESS)
    {
        RsErr() << "failed to initialize new keys serialising structure" ;
        _pubring_changed = true;
        return false;
    }

    for(const RsPgpId& id : keys)
    {
        RNP_KEY_HANDLE_STRUCT(key_handle);

        if(rnp_locate_key(mRnpFfi,"keyid",id.toStdString().c_str(),&key_handle) != RNP_SUCCESS || key_handle == nullptr)
            continue;	// removed from the keyring since it was imported

        // Not armoured: the same packets as rnp_save_keys() writes for this key.
        if(rnp_key_export(key_handle, keys_output, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS) != RNP_SUCCESS)
        {
            RsErr() << "failed to serialise new key " << id ;
            _pubring_changed = true;
            return false;
        }
    }

    uint8_t *buf = nullptr;
    size_t size = 0;

    if (rnp_output_memory_get_buf(keys_output, &buf, &size, false) != RNP_SUCCESS)
    {
        RsErr() << "failed to get the serialised new keys" ;
        _pubring_changed = true;
        return false;
    }
    if(buf == nullptr || size == 0)
        return false;	// every new key was removed meanwhile

    data.assign((const char*)buf, size);
    return true;
}

// What a key is made of: its user ids and subkeys, and the signatures of the key, of each user id and of each
// subkey, a signature known by its issuer, creation time and type. Sorted, so that two copies of a key compare
// whatever the order of their packets.
static bool rnpSignatureText(rnp_signature_handle_t sig, std::string& text)
{
    RNP_BUFFER_STRUCT(keyid);
    RNP_BUFFER_STRUCT(type);
    uint32_t creation = 0;

    if(rnp_signature_get_keyid(sig,&keyid) != RNP_SUCCESS || rnp_signature_get_creation(sig,&creation) != RNP_SUCCESS
            || rnp_signature_get_type(sig,&type) != RNP_SUCCESS)
        return false;

    text = std::string(keyid != nullptr ? keyid : "") + " " + std::to_string(creation) + " " + std::string(type != nullptr ? type : "");
    return true;
}

static bool rnpKeySignatures(rnp_key_handle_t key, const std::string& prefix, std::vector<std::string>& content)
{
    size_t count = 0;
    if(rnp_key_get_signature_count(key,&count) != RNP_SUCCESS)
        return false;

    for(size_t i=0;i<count;++i)
    {
        RNP_SIGNATURE_HANDLE_STRUCT(sig);
        std::string text;

        if(rnp_key_get_signature_at(key,i,&sig) != RNP_SUCCESS || !rnpSignatureText(sig,text))
            return false;
        content.push_back(prefix + "sig " + text);
    }
    return true;
}

static bool rnpKeyContent(rnp_key_handle_t key, std::vector<std::string>& content)
{
    content.clear();

    if(!rnpKeySignatures(key,"key ",content))
        return false;

    size_t uids = 0;
    if(rnp_key_get_uid_count(key,&uids) != RNP_SUCCESS)
        return false;

    for(size_t i=0;i<uids;++i)
    {
        RNP_BUFFER_STRUCT(uid_text);
        RNP_UID_HANDLE_STRUCT(uid);
        size_t count = 0;

        if(rnp_key_get_uid_at(key,i,&uid_text) != RNP_SUCCESS || rnp_key_get_uid_handle_at(key,i,&uid) != RNP_SUCCESS
                || rnp_uid_get_signature_count(uid,&count) != RNP_SUCCESS)
            return false;

        const std::string prefix = "uid " + std::string(uid_text != nullptr ? uid_text : "") + " ";
        content.push_back(prefix);

        for(size_t j=0;j<count;++j)
        {
            RNP_SIGNATURE_HANDLE_STRUCT(sig);
            std::string text;

            if(rnp_uid_get_signature_at(uid,j,&sig) != RNP_SUCCESS || !rnpSignatureText(sig,text))
                return false;
            content.push_back(prefix + "sig " + text);
        }
    }

    size_t subkeys = 0;
    if(rnp_key_get_subkey_count(key,&subkeys) != RNP_SUCCESS)
        return false;

    for(size_t i=0;i<subkeys;++i)
    {
        RNP_KEY_HANDLE_STRUCT(subkey);
        RNP_BUFFER_STRUCT(fprint);

        if(rnp_key_get_subkey_at(key,i,&subkey) != RNP_SUCCESS || rnp_key_get_fprint(subkey,&fprint) != RNP_SUCCESS)
            return false;

        const std::string prefix = "subkey " + std::string(fprint != nullptr ? fprint : "") + " ";
        content.push_back(prefix);

        if(!rnpKeySignatures(subkey,prefix,content))
            return false;
    }
    std::sort(content.begin(),content.end());
    return true;
}

void RNPPGPHandler::preloadPublicKeyring(const std::string& keyring_file, rstime_t file_time)
{
    // Written in the current second: it may be written again within the same second, which its modification
    // time would not show. Read whole under the mutex.
    if(file_time >= time(NULL))
        return;

    rnp_ffi_t ffi = nullptr;
    FFI_CREATE(ffi);

    if(ffi == nullptr)
        return;

    {
        RNP_INPUT_STRUCT(input);

        // The same flags as a reload under the mutex: the keys are parsed (their key material loaded) here.
        if(rnp_input_from_path(&input,keyring_file.c_str()) != RNP_SUCCESS
                || rnp_import_keys(ffi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, nullptr) != RNP_SUCCESS)
        {
            rnp_ffi_destroy(ffi);
            return;	// read whole under the mutex
        }
    }

    std::lock_guard<std::mutex> lock(mPreloadMtx);

    if(mPreloadedPubring != nullptr)
        rnp_ffi_destroy(mPreloadedPubring);

    mPreloadedPubring = ffi;
    mPreloadedPubringPath = keyring_file;
    mPreloadedPubringTime = file_time;
}

bool RNPPGPHandler::locked_importPreloadedPubring(const std::string& keyring_file)
{
    rnp_ffi_t preloaded = nullptr;
    rstime_t preloaded_time = 0;
    {
        std::lock_guard<std::mutex> lock(mPreloadMtx);

        if(mPreloadedPubring == nullptr || mPreloadedPubringPath != keyring_file)
            return false;

        preloaded = mPreloadedPubring;
        preloaded_time = mPreloadedPubringTime;
        mPreloadedPubring = nullptr;
    }
    rnp_ffi_autodelete preloaded_destructor(preloaded);

    // Written again since it was read: read the file whole.
    rstime_t file_time = 0;
    if(!fileModificationTime(keyring_file,file_time) || file_time > preloaded_time)
        return false;

    RNP_OUTPUT_STRUCT(output);
    if(rnp_output_to_memory(&output,0) != RNP_SUCCESS)
        return false;

    rnp_identifier_iterator_t it = nullptr;
    if(rnp_identifier_iterator_create(preloaded,&it,"fingerprint") != RNP_SUCCESS)
        return false;

    uint32_t new_keys = 0;
    uint32_t changed_keys = 0;
    bool ok = true;
    const char *fingerprint = nullptr;

    while(rnp_identifier_iterator_next(it,&fingerprint) == RNP_SUCCESS && fingerprint != nullptr)
    {
        RNP_KEY_HANDLE_STRUCT(key);
        bool subkey = false;

        if(rnp_locate_key(preloaded,"fingerprint",fingerprint,&key) != RNP_SUCCESS || key == nullptr
                || rnp_key_is_sub(key,&subkey) != RNP_SUCCESS)
        {
            ok = false;
            break;
        }
        if(subkey)
            continue;	// exported with its primary key

        RNP_KEY_HANDLE_STRUCT(current);
        rnp_locate_key(mRnpFfi,"fingerprint",fingerprint,&current);

        // Nothing on disk that the keyring does not have: keys and signatures added in memory and not
        // saved yet make no difference.
        std::vector<std::string> disk_content, current_content;

        if(current != nullptr && rnpKeyContent(key,disk_content) && rnpKeyContent(current,current_content)
                && std::includes(current_content.begin(),current_content.end(),disk_content.begin(),disk_content.end()))
            continue;

        if(rnp_key_export(key,output,RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS) != RNP_SUCCESS)
        {
            ok = false;
            break;
        }
        if(current == nullptr)
            ++new_keys;
        else
            ++changed_keys;
    }
    rnp_identifier_iterator_destroy(it);

    if(!ok)
        return false;

    if(new_keys + changed_keys == 0)
        return true;

    uint8_t *buf = nullptr;
    size_t size = 0;
    RNP_INPUT_STRUCT(input);
    RNP_BUFFER_STRUCT(result);

    if(rnp_output_memory_get_buf(output,&buf,&size,false) != RNP_SUCCESS
            || rnp_input_from_memory(&input,buf,size,false) != RNP_SUCCESS
            || rnp_import_keys(mRnpFfi, input, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, &result) != RNP_SUCCESS)
        return false;

    RsInfo() << "Public keyring changed on disk: " << new_keys << " new and " << changed_keys
             << " changed keys imported (the file was read without the keyring mutex)" ;
    return true;
}

bool RNPPGPHandler::locked_updateKeyringFromDisk(bool secret, const std::string& keyring_file)
{
    // A copy of the file read and parsed without the mutex, when it is still the current file.
    if(!secret && locked_importPreloadedPubring(keyring_file))
        return true;

    RNP_INPUT_STRUCT(input);

    rnp_input_from_path(&input,keyring_file.c_str());

    uint32_t flags = secret ? RNP_LOAD_SAVE_SECRET_KEYS : RNP_LOAD_SAVE_PUBLIC_KEYS;
    flags |= RNP_LOAD_SAVE_PERMISSIVE;

    RNP_BUFFER_STRUCT(result);

    if(rnp_import_keys(mRnpFfi, input, flags, &result) != RNP_SUCCESS)
    {
        RS_ERR("Cannot sync keyring file " + keyring_file);
        return false;
    }

    if(result)
        RsInfo() << "Updated keyring with the following keys: " << result ;

    return true;
}

#ifdef TO_REMOVE
void OpenPGPSDKHandler::locked_mergeKeyringFromDisk(ops_keyring_t *keyring,
													std::map<RsPgpId,PGPCertificateInfo>& kmap,
													const std::string& keyring_file)
{
#ifdef DEBUG_PGPHANDLER
    RsErr() << "Merging keyring " << keyring_file << " from disk to memory." ;
#endif

	// 1 - load keyring into a temporary keyring list.
    ops_keyring_t *tmp_keyring = OpenPGPSDKHandler::allocateOPSKeyring() ;

	if(ops_false == ops_keyring_read_from_file(tmp_keyring, false, keyring_file.c_str()))
	{
        RsErr() << "OpenPGPSDKHandler::locked_mergeKeyringFromDisk(): cannot read keyring. File corrupted?" ;
		ops_keyring_free(tmp_keyring) ;
		return ;
	}

	// 2 - load new keys and merge existing key signatures

	for(int i=0;i<tmp_keyring->nkeys;++i)
		locked_addOrMergeKey(keyring,kmap,&tmp_keyring->keys[i]) ;// we dont' account for the return value. This is disk merging, not local changes.	

	// 4 - clean
	ops_keyring_free(tmp_keyring) ;
}
#endif

bool RNPPGPHandler::removeKeysFromPGPKeyring(const std::set<RsPgpId>& keys_to_remove,std::string& backup_file,uint32_t& error_code)
{
	// 1 - lock everything.
	//
	RsStackMutex mtx(pgphandlerMtx) ;				// lock access to PGP memory structures.
	RsStackFileLock flck(_pgp_lock_filename) ;	// lock access to PGP directory.

	error_code = PGP_KEYRING_REMOVAL_ERROR_NO_ERROR ;

	// 2 - sync everything.
	//
	locked_syncPublicKeyring() ;

    // 3 - make a backup of the public keyring
    //
    char template_name[_pubring_path.length()+8] ;
    sprintf(template_name,"%s.XXXXXX",_pubring_path.c_str()) ;

#if defined __USE_XOPEN_EXTENDED || defined __USE_XOPEN2K8
    int fd_keyring_backup(mkstemp(template_name));
    if (fd_keyring_backup == -1)
#else
    if(mktemp(template_name) == NULL)
#endif
    {
        RsErr() << "OpenPGPSDKHandler::removeKeysFromPGPKeyring(): cannot create keyring backup file. Giving up." ;
        error_code = PGP_KEYRING_REMOVAL_ERROR_CANNOT_CREATE_BACKUP ;
        return false ;
    }
#if defined __USE_XOPEN_EXTENDED || defined __USE_XOPEN2K8
    close(fd_keyring_backup);	// TODO: keep the file open and use the fd
#endif

    if(!locked_writeKeyringToDisk(false, template_name))
    {
        RsErr() << "Cannot backup public keyring before removing keys. Operation cancelled." ;
        return false;
    }
	backup_file = std::string(template_name,_pubring_path.length()+7) ;

    RsErr() << "Keyring was backed up to file " << backup_file ;

	// Remove keys from the keyring, and update the keyring map.
	//
    for(std::set<RsPgpId>::const_iterator it(keys_to_remove.begin());it!=keys_to_remove.end();++it)
	{
        RNP_KEY_HANDLE_STRUCT(key_handle);
        if(!locateKeyById(mRnpFfi,*it,&key_handle))
        {
            RsErr() << "Cannot find key " << it->toStdString() << " into keyring." ;
            continue;
        }

        bool have_secret = false;
        rnp_key_have_secret(key_handle,&have_secret);

        if(have_secret)
		{
            RsErr() << "Can't remove key " << (*it).toStdString() << " since its a secret key!" ;
			continue ;
		}

		std::map<RsPgpId,PGPCertificateInfo>::iterator res = _public_keyring_map.find(*it) ;

		if(res == _public_keyring_map.end())
		{
            RsErr() << "Can't remove key " << (*it).toStdString() << " from keyring: key not found in keyring map." ;
			continue ;
		}

		// Move the last key to the freed place. This deletes the key in place.
		//
        if(rnp_key_remove(key_handle,RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SUBKEYS) != RNP_SUCCESS)
        {
            RsErr() << "Failed to remove key " << (*it).toStdString() << ": rnp_key_remove failed." ;
            continue ;
        }

		// Erase the info from the keyring map.
		//
		_public_keyring_map.erase(res) ;
	}

	// Everything went well, sync back the keyring on disk
	
	_pubring_changed = true ;
	_trustdb_changed = true ;

	locked_syncPublicKeyring() ;
	locked_syncTrustDatabase() ;

	return true ;
}
