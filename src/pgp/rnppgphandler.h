/*******************************************************************************
 * libretroshare/src/pgp: pgphandler.h                                         *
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
#pragma once

#include <stdint.h>
#include <string>
#include <list>
#include <map>
#include <set>
#include <mutex>

#include "util/rsthreads.h"
#include "pgp/pgphandler.h"
#include "retroshare/rstypes.h"

#include "rnp/rnp.h"

class RNPPGPHandler: public PGPHandler
{
public:
        RNPPGPHandler(	const std::string& path_to_public_keyring,
						const std::string& path_to_secret_keyring, 
						const std::string& path_to_trust_database, 
						const std::string& pgp_lock_file) ;

        virtual ~RNPPGPHandler() ;

        //================================================================================================//
        //                                Implemented API from PGPHandler                                 //
        //================================================================================================//

        virtual bool removeKeysFromPGPKeyring(const std::set<RsPgpId>& key_ids,std::string& backup_file,uint32_t& error_code) override;
        virtual bool GeneratePGPCertificate(const std::string& name, const std::string& email, const std::string& passphrase, RsPgpId& pgpId, const int keynumbits, std::string& errString) override;

        virtual std::string SaveCertificateToString(const RsPgpId& id,bool include_signatures) const override;
        virtual bool exportPublicKey( const RsPgpId& id, unsigned char*& mem_block, size_t& mem_size, bool armoured, bool include_signatures ) const override;

        virtual bool exportGPGKeyPair(const std::string& filename,const RsPgpId& exported_key_id) const override;
        virtual bool exportGPGKeyPairToString( std::string& data, const RsPgpId& exportedKeyId, bool includeSignatures, std::string& errorMsg ) const override;
        virtual bool getGPGDetailsFromBinaryBlock(const unsigned char *mem_block,size_t mem_size,RsPgpId& key_id, std::string& name, std::list<RsPgpId>& signers) const override;
        virtual bool importGPGKeyPair(const std::string& filename,RsPgpId& imported_key_id,std::string& import_error) override;
        virtual bool importGPGKeyPairFromString(const std::string &data, RsPgpId &imported_key_id, std::string &import_error) override;
        virtual bool encryptTextToFile(const RsPgpId& key_id,const std::string& text,const std::string& outfile) override;
        virtual bool encryptDataBin(const RsPgpId& key_id,const void *data, const uint32_t len, unsigned char *encrypted_data, unsigned int *encrypted_data_len) override;
        virtual bool decryptDataBin(const RsPgpId& /*key_id*/,const void *encrypted_data, const uint32_t encrypted_len, unsigned char *data, unsigned int *data_len) override;
        virtual bool decryptTextFromFile(const RsPgpId&,std::string& text,const std::string& inputfile) override;
        virtual bool SignDataBin(const RsPgpId& id,const void *data, const uint32_t len, unsigned char *sign, unsigned int *signlen,bool use_raw_signature, std::string reason /* = "" */) override;
        virtual bool privateSignCertificate(const RsPgpId& ownId,const RsPgpId& id_of_key_to_sign) override;
        virtual uint32_t keyOldVersionsState(const RsPgpId& id) const override;
        virtual bool makeKeyReadableByOldVersions(const RsPgpId& id,const std::string& passphrase,std::string& error_string) override;
        virtual bool restoreKeySelfSignature(const RsPgpId& id,std::string& error_string) override;
        virtual bool VerifySignBin(const void *literal_data, uint32_t literal_data_length, unsigned char *sign, unsigned int sign_len, const RsPgpFingerprint &key_fingerprint) override;
        virtual bool getKeyFingerprint(const RsPgpId& id, RsPgpFingerprint& fp) const override;
        virtual bool haveSecretKey(const RsPgpId& id) const override;

        //================================================================================================//
        //                                Local methods to RNPPGPHandler                                  //
        //================================================================================================//

        void locked_timeStampKey(const RsPgpId& key_id);

    private:

        // RNP context in which getGPGDetailsFromBinaryBlock() reads a key: made once with the handler, emptied
        // before and after each read, used under its own mutex, which is never waited for. Making a context
        // sets up a random generator, whose code a node idle for a while reads back from disk.
        struct ParseFfi
        {
            ParseFfi();
            ~ParseFfi();

            std::mutex mtx;
            rnp_ffi_t ffi = nullptr;
        };
        mutable ParseFfi mParseFfi;

        bool LoadCertificate(const unsigned char *data,uint32_t data_len,bool armoured,RsPgpId& id,std::string& error_string) override;

        bool locked_writeKeyringToDisk(bool secret, const std::string& keyring_file) override;
        bool locked_serialiseKeyring(bool secret, std::string& data) override;
        bool locked_serialiseNewKeys(std::string& data) override;
        bool locked_hasNewKeys() const override { return !_new_public_keys.empty(); }

        // Public keys imported as new since the keyring file was last written, and not in it yet.
        std::set<RsPgpId> _new_public_keys;
        bool locked_updateKeyringFromDisk(bool secret, const std::string& keyring_file) override;

        bool locked_saveKeyring(bool secret);
        bool locked_importKeyring(const std::string& path, uint32_t flags);
        bool locked_importKeyringFile(const std::string& path, uint32_t flags);

        bool importKeyPairData(rnp_input_t input);
        bool encryptData(const RsPgpId& key_id, bool armored, rnp_input_t input, rnp_output_t output);

        /**
         * Gets the passphrase of the secret key `id` for an operation that
         * needs that key, checked against it. The passphrase callback can wait
         * for the user, through a dialog on the GUI thread, and the GUI thread
         * can need the PGP handler meanwhile: it is called without
         * pgphandlerMtx, which is taken only to read and check the key. Asks
         * again, up to three times, when the passphrase does not unlock the
         * key. `passwd` stays empty for a key that has no passphrase.
         * @return false if there is no such secret key or the user cancelled
         */
        bool getCheckedPassphrase(const RsPgpId& id, std::string& passwd);

        // RNP structures

        rnp_ffi_t mRnpFfi;

        void preloadPublicKeyring(const std::string& keyring_file, rstime_t file_time) override;

        // Imports the new and changed keys of the public keyring file read by preloadPublicKeyring(), when it
        // is still the current file. False when there is none, or on any failure: the file is then read whole.
        bool locked_importPreloadedPubring(const std::string& keyring_file);

        // Public keyring file read and parsed by preloadPublicKeyring(), waiting for the next
        // locked_updateKeyringFromDisk() of that file. Guarded by mPreloadMtx, not by pgphandlerMtx.
        std::mutex mPreloadMtx;
        rnp_ffi_t mPreloadedPubring = nullptr;
        std::string mPreloadedPubringPath;
        rstime_t mPreloadedPubringTime = 0;

        void initCertificateInfo(const rnp_key_handle_t& key_handle);

        // The self-signature of a key of ours and RetroShare 0.6.7.x (keyOldVersionsState)
        std::string originalSelfSignaturePath(const RsPgpId& id) const;
        bool locked_replaceSelfSignature(const RsPgpId& id,const std::vector<uint8_t>& block,bool expect_fingerprint,const std::vector<uint8_t>& rollback,std::string& error_string);
#ifdef TO_REMOVE


		// Returns true if the signatures have been updated
		//
		bool validateAndUpdateSignatures(PGPCertificateInfo& cert,const ops_keydata_t *keydata) ;

        /** Check public/private key and import them into the keyring
         * @param keyring keyring with the new public/private key pair. Will be freed by the function.
         * @param imported_key_id PGP id of the imported key
         * @param import_error human readbale error message
         * @returns true on success
         * */
        bool checkAndImportKeyPair(ops_keyring_t *keyring, RsPgpId& imported_key_id,std::string& import_error);

		const ops_keydata_t *locked_getPublicKey(const RsPgpId&,bool stamp_the_key) const;
		const ops_keydata_t *locked_getSecretKey(const RsPgpId&) const ;

		void locked_mergeKeyringFromDisk(ops_keyring_t *keyring, std::map<RsPgpId,PGPCertificateInfo>& kmap, const std::string& keyring_file) ;
		bool locked_addOrMergeKey(ops_keyring_t *keyring,std::map<RsPgpId,PGPCertificateInfo>& kmap,const ops_keydata_t *keydata) ;

		// Members.
		//
		ops_keyring_t *_pubring ;
		ops_keyring_t *_secring ;

        void printOPSKeys() const;

        // Helper functions.
		//
		static std::string makeRadixEncodedPGPKey(const ops_keydata_t *key,bool include_signatures) ;
		static ops_keyring_t *allocateOPSKeyring() ;
		static void addNewKeyToOPSKeyring(ops_keyring_t*, const ops_keydata_t&) ;
		static bool mergeKeySignatures(ops_keydata_t *dst,const ops_keydata_t *src) ;	// returns true if signature lists are different
#endif
};
