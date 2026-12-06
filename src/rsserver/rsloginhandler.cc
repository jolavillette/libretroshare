/*******************************************************************************
 * libretroshare/src/rsserver: rsloginhandler.cc                                *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright 2018         retroshare team <contact@retroshare.cc>       *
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

#include <string>
#include <iostream>
#include <chrono>
#include <cstdlib>
#include <mutex>
#include <pqi/authgpg.h>
#include "rsloginhandler.h"
#include "util/rsdir.h"
#include "retroshare/rsinit.h"
#include "retroshare/rsevents.h"
#include "util/rsdebug.h"

//#define DEBUG_RSLOGINHANDLER 1

std::string RsLoginHandler::cached_pgp_passphrase;

bool RsLoginHandler::getSSLPassword( const RsPeerId& ssl_id,
                                     bool enable_gpg_ask_passwd,
                                     std::string& ssl_passwd )
{

#ifdef RS_AUTOLOGIN
	// First, see if autologin is available
	if(tryAutoLogin(ssl_id,ssl_passwd)) return true;
#endif // RS_AUTOLOGIN

	// If we're not expecting to enter a passwd (e.g. test for autologin before
	// display of the login window), safely respond false.
	if(!enable_gpg_ask_passwd) return false;

	return getSSLPasswdFromGPGFile(ssl_id,ssl_passwd);
}

bool RsLoginHandler::checkAndStoreSSLPasswdIntoGPGFile(
        const RsPeerId& ssl_id, const std::string& ssl_passwd )
{
	// We want to pursue login with gpg passwd. Let's do it:
	FILE *sslPassphraseFile = RsDirUtil::rs_fopen(
	            getSSLPasswdFileName(ssl_id).c_str(), "r");

	if(sslPassphraseFile)	// already have it.
	{
		fclose(sslPassphraseFile);
		return true ;
	}

    bool ok = AuthPGP::encryptTextToFile( ssl_passwd, getSSLPasswdFileName(ssl_id));

	if (!ok) std::cerr << "Encrypting went wrong !" << std::endl;

	return ok;
}

bool RsLoginHandler::getSSLPasswdFromGPGFile(const RsPeerId& ssl_id,std::string& sslPassword)
{
	/* Let's read the password from an encrypted file, before check if there's
	 * an ssl_passpharese_file that we can decrypt with PGP */
	FILE *sslPassphraseFile = RsDirUtil::rs_fopen(
	            getSSLPasswdFileName(ssl_id).c_str(), "r");

	if (!sslPassphraseFile)
	{
		std::cerr << "No password provided, and no sslPassphraseFile : "
		          << getSSLPasswdFileName(ssl_id).c_str() << std::endl;
		return 0;
	}

	fclose(sslPassphraseFile);

#ifdef DEBUG_RSLOGINHANDLER
	std::cerr << "opening sslPassphraseFile : "
	          << getSSLPasswdFileName(ssl_id).c_str() << std::endl;
#endif

	std::string plain;
    if ( AuthPGP::decryptTextFromFile( plain, getSSLPasswdFileName(ssl_id)) )
	{
		sslPassword = plain;
#ifdef DEBUG_RSLOGINHANDLER
		if(sslPassword.length() > 0)
			std::cerr << "Decrypting went ok !" << std::endl;
		else
			std::cerr << "Passphrase is empty!" << std::endl;
#endif

		return sslPassword.length() > 0 ;
	}
	else
	{
		sslPassword = "";
		std::cerr << "Error : decrypting went wrong !" << std::endl;

		return false;
	}
}


std::string RsLoginHandler::getSSLPasswdFileName(const RsPeerId& /*ssl_id*/)
{
	return RsAccounts::AccountKeysDirectory() + "/" + "ssl_passphrase.pgp";
}

bool RsLoginHandler::askForPassword(const std::string& title, const std::string& key_details, bool prev_is_bad, std::string& password,bool& cancelled)
{
    RsDbg() << "asked for passwd: title=\"" << title << "\" key_details=\"" << key_details << "\" prev_is_bad=" << prev_is_bad ;

    if(cached_pgp_passphrase.empty() || prev_is_bad)
    {
        RsDbg() << "  no passwd available in cache or previous passwd is bad. Clearing and re-asking." ;
        clearPgpPassphrase();	// so that we know if the subsequent request is cancelled or not.

        auto ev = std::make_shared<RsSystemEvent>();
        ev->mEventCode = RsSystemEventCode::PASSWORD_REQUESTED;
        ev->passwd_request_key_details = key_details;
        ev->passwd_request_title = title;
        ev->passwd_request_prev_is_bad = prev_is_bad;

        // Call the RsEvent blocking API
        // This call should request the user for passphrase and then store it into cached_pgp_passphrase

        RsDbg() << "  sending sync event to ask for passwd." ;
        rsEvents->sendEvent(ev);
        RsDbg() << "  return from sync event to ask for passwd.";
    }
    else
        RsDbg() << "  passwd is available in cache.";

    if(cached_pgp_passphrase.empty())	// request was cancelled.
    {
        cancelled = true;
        return false;
    }
    else
        cancelled = false;

    password = cached_pgp_passphrase;
    return true;
}

bool RsLoginHandler::cachePgpPassphrase(const std::string& s)
{
    clearPgpPassphrase() ;
    cached_pgp_passphrase = s ;

    std::cerr << "(WW) Caching PGP passphrase." << std::endl;
    return true ;
}
bool RsLoginHandler::clearPgpPassphrase()
{
    std::cerr << "(WW) Clearing PGP passphrase." << std::endl;

    // Just whipe out the memory instead of just releasing it.

    for(uint32_t i=0;i<cached_pgp_passphrase.length();++i)
        cached_pgp_passphrase[i] = 0 ;

    cached_pgp_passphrase.clear();
    return true ;
}
#ifdef RS_AUTOLOGIN

#if defined(HAS_GNOME_KEYRING) || defined(__FreeBSD__) || defined(__OpenBSD__)
#	include <gnome-keyring-1/gnome-keyring.h>

GnomeKeyringPasswordSchema my_schema = {
    GNOME_KEYRING_ITEM_ENCRYPTION_KEY_PASSWORD,
    {
        { "RetroShare SSL Id", GNOME_KEYRING_ATTRIBUTE_TYPE_STRING },
        { NULL, (GnomeKeyringAttributeType)0 }
    },
    NULL,
    NULL,
    NULL
};
#elif defined(HAS_LIBSECRET)
#include <libsecret/secret.h>
const SecretSchema *libsecret_get_schema(void)
{
	static const SecretSchema the_schema = {
	    "org.Retroshare.Password", SECRET_SCHEMA_NONE,
	    {
	        {  "RetroShare SSL Id", SECRET_SCHEMA_ATTRIBUTE_STRING },
	        {  nullptr, static_cast<SecretSchemaAttributeType>(0) },
	    },
	    0,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr
	};
	return &the_schema;
}

#include <unistd.h>

/* libsecret keeps the secrets in a file, through the portal, inside Flatpak and Snap
 * and when SECRET_BACKEND is "file": the Secret Service is not involved then. */
static bool libsecret_uses_secret_service()
{
	const char *backend = getenv("SECRET_BACKEND");
	if(backend && std::string(backend) == "file")
		return false;

	return getenv("SNAP_NAME") == nullptr && access("/.flatpak-info", F_OK) != 0;
}

/* The synchronous calls of libsecret wait for the Secret Service of the session bus and
 * have no timeout of their own. On a session bus that knows how to start the service
 * but where it never comes up (a remote desktop session whose keyring daemon sits on
 * another bus), each call blocks for the activation timeout of D-Bus, 25 seconds.
 * So the bus is asked first: is the service there, and if not, can it be started
 * within a short time. While a start that timed out is still pending on the bus, the
 * start is not asked again; the presence of the service is checked at every call, so a
 * keyring that comes up later is used.
 * `operation` names the caller in the log line of a refusal. */
static bool libsecret_service_reachable(const char *operation)
{
	static const gint BUS_TIMEOUT_MS = 3000;
	static const std::chrono::seconds DBUS_ACTIVATION_TIMEOUT(25);
	static const char *const SECRETS = "org.freedesktop.secrets";

	static std::mutex mutex;
	static std::chrono::steady_clock::time_point startPendingUntil;

	if(!libsecret_uses_secret_service())
		return true;

	std::lock_guard<std::mutex> lock(mutex);

	GError *error = nullptr;
	GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &error);
	bool reachable = false;
	std::string reason = "no session bus";

	if(bus)
	{
		GVariant *reply = g_dbus_connection_call_sync(
		            bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
		            "org.freedesktop.DBus", "NameHasOwner",
		            g_variant_new("(s)", SECRETS),
		            G_VARIANT_TYPE("(b)"), G_DBUS_CALL_FLAGS_NONE,
		            BUS_TIMEOUT_MS, nullptr, &error );
		const bool busAnswers = (reply != nullptr);
		if(reply)
		{
			gboolean owned = FALSE;
			g_variant_get(reply, "(b)", &owned);
			reachable = owned;
			g_variant_unref(reply);
		}

		/* A bus that does not answer is not asked anything more. */
		if(reachable || !busAnswers)
			;
		else if(std::chrono::steady_clock::now() < startPendingUntil)
			reason = "the service was asked to start and has not come up";
		else
		{
			reply = g_dbus_connection_call_sync(
			            bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
			            "org.freedesktop.DBus", "StartServiceByName",
			            g_variant_new("(su)", SECRETS, 0u),
			            G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE,
			            BUS_TIMEOUT_MS, nullptr, &error );
			if(reply)
			{
				reachable = true;
				g_variant_unref(reply);
			}
			else if(g_error_matches(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT))
				startPendingUntil = std::chrono::steady_clock::now()
				        + DBUS_ACTIVATION_TIMEOUT;
		}
		g_object_unref(bus);
	}

	if(error)
	{
		reason = error->message;
		g_error_free(error);
	}

	if(!reachable)
		RsWarn() << __PRETTY_FUNCTION__ << " No Secret Service (keyring) on the"
		         << " session bus, " << operation << " of the node password"
		         << " skipped: " << reason << std::endl;

	return reachable;
}
#endif


#ifdef __APPLE__
	/* OSX Headers */

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#endif

/******************************** WINDOWS/UNIX SPECIFIC PART ******************/
/* WINDOWS STRUCTURES FOR DPAPI */

#ifndef WINDOWS_SYS /* UNIX */

#include <openssl/rc4.h>

#else
/******************************** WINDOWS/UNIX SPECIFIC PART ******************/


#include <windows.h>
#include <wincrypt.h>
#include <iomanip>

/*
class CRYPTPROTECT_PROMPTSTRUCT;
*/

#ifdef __cplusplus
extern "C" {
#endif

#ifdef WINDOWS_SYS
#if defined(__CYGWIN__)

typedef struct _CRYPTPROTECT_PROMPTSTRUCT {
  DWORD cbSize;
  DWORD dwPromptFlags;
  HWND hwndApp;
  LPCWSTR szPrompt;
} CRYPTPROTECT_PROMPTSTRUCT,
 *PCRYPTPROTECT_PROMPTSTRUCT;

#endif
#endif

/* definitions for the two functions */
__declspec (dllimport)
extern BOOL WINAPI CryptProtectData(
  DATA_BLOB* pDataIn,
  LPCWSTR szDataDescr,
  DATA_BLOB* pOptionalEntropy,
  PVOID pvReserved,
  /* PVOID prompt, */
  /* CRYPTPROTECT_PROMPTSTRUCT* pPromptStruct, */
  CRYPTPROTECT_PROMPTSTRUCT* pPromptStruct,
  DWORD dwFlags,
  DATA_BLOB* pDataOut
);

__declspec (dllimport)
extern BOOL WINAPI CryptUnprotectData(
  DATA_BLOB* pDataIn,
  LPWSTR* ppszDataDescr,
  DATA_BLOB* pOptionalEntropy,
  PVOID pvReserved,
  /* PVOID prompt, */
  /* CRYPTPROTECT_PROMPTSTRUCT* pPromptStruct, */
  CRYPTPROTECT_PROMPTSTRUCT* pPromptStruct,
  DWORD dwFlags,
  DATA_BLOB* pDataOut
);

#ifdef __cplusplus
}
#endif

#endif


bool RsLoginHandler::tryAutoLogin(const RsPeerId& ssl_id,std::string& ssl_passwd)
{
#ifdef DEBUG_RSLOGINHANDLER
	std::cerr << "RsTryAutoLogin()" << std::endl;
#endif

	/******************************** WINDOWS/UNIX SPECIFIC PART ******************/
#ifndef __HAIKU__
#ifndef WINDOWS_SYS /* UNIX */
#if defined(HAS_GNOME_KEYRING) || defined(__FreeBSD__) || defined(__OpenBSD__)

	gchar *passwd = NULL;

#ifdef DEBUG_RSLOGINHANDLER
	std::cerr << "Using attribute: " << ssl_id << std::endl;
#endif
	if( gnome_keyring_find_password_sync(&my_schema, &passwd,"RetroShare SSL Id",ssl_id.toStdString().c_str(),NULL) == GNOME_KEYRING_RESULT_OK )
	{
		std::cout << "Got SSL passwd ********************" /*<< passwd*/ << " from gnome keyring" << std::endl;
		ssl_passwd = std::string(passwd);
		return true ;
	}
	else
	{
#ifdef DEBUG_RSLOGINHANDLER
		std::cerr << "Could not get passwd from gnome keyring" << std::endl;
#endif
		return false ;
	}
#elif defined(HAS_LIBSECRET)
	if(!libsecret_service_reachable("lookup"))
		return false;

	// do synchronous lookup

#ifdef DEBUG_RSLOGINHANDLER
	std::cerr << "Using attribute: " << ssl_id << std::endl;
#endif

	GError *error = nullptr;
	gchar *password = secret_password_lookup_sync (libsecret_get_schema(), nullptr, &error,
	                                               "RetroShare SSL Id", ssl_id.toStdString().c_str(),
	                                               NULL);

	if (error) {
		g_error_free (error);
#ifdef DEBUG_RSLOGINHANDLER
		std::cerr << "Could not get passwd using libsecret: error" << std::endl;
#endif
		return false;
	} else if (!password) {
		/* password will be null, if no matching password found */
#ifdef DEBUG_RSLOGINHANDLER
		std::cerr << "Could not get passwd using libsecret: not found" << std::endl;
#endif
		return false;
	} else {
		std::cout << "Got SSL passwd ********************" /*<< passwd*/ << " using libsecret" << std::endl;
		ssl_passwd = std::string(password);

		secret_password_free (password);
		return true;
	}
#ifdef DEBUG_RSLOGINHANDLER
	std::cerr << "Could not get passwd from gnome keyring: unknown" << std::endl;
#endif
	//return false; //Never used returned before
#else
	/******************** OSX KeyChain stuff *****************************/
#ifdef __APPLE__

	std::cerr << "RsTryAutoLogin() OSX Version" << std::endl;
	//Call SecKeychainFindGenericPassword to get a password from the keychain:

	void *passwordData = NULL;
	UInt32 passwordLength = 0;
        std::string idtemp = ssl_id.toStdString();
        const char *userId = idtemp.c_str();
        UInt32 uidLength = strlen(userId);
	SecKeychainItemRef itemRef = NULL;

	OSStatus status = SecKeychainFindGenericPassword (
			NULL,           // default keychain
			10,             // length of service name
			"Retroshare",   // service name
			uidLength,             // length of account name
			userId,   // account name
			&passwordLength,  // length of password
			&passwordData,   // pointer to password data
			&itemRef         // the item reference
			);

	std::cerr << "RsTryAutoLogin() SecKeychainFindGenericPassword returned: " << status << std::endl;

	if (status != 0)
	{
		std::cerr << "RsTryAutoLogin() Error " << std::endl;

		/* error */
		if (status == errSecItemNotFound) 
		{ 
			//Is password on keychain?
			std::cerr << "RsTryAutoLogin() Error - Looks like password is not in KeyChain " << std::endl;
		}
	}
	else
	{
		std::cerr << "RsTryAutoLogin() Password found on KeyChain! " << std::endl;

		/* load up password to correct location */
		ssl_passwd.clear();
		ssl_passwd.insert(0, (char*)passwordData, passwordLength);
	}

	//Free the data allocated by SecKeychainFindGenericPassword:

	SecKeychainItemFreeContent (
			NULL,           //No attribute data to release
			passwordData    //Release data buffer allocated by SecKeychainFindGenericPassword
			);

	if (itemRef) CFRelease(itemRef);

	return (status == 0);

	/******************** OSX KeyChain stuff *****************************/
#endif // APPLE
#endif // HAS_GNOME_KEYRING / HAS_LIBSECRET
#else /******* WINDOWS BELOW *****/

	/* try to load from file */
	std::string entropy = getSSLPasswdFileName(ssl_id);
	/* get the data out */

	DATA_BLOB DataIn;
	DATA_BLOB DataEnt;
	DATA_BLOB DataOut = { 0, nullptr };

	BYTE *pbDataEnt   =(BYTE *)  strdup(entropy.c_str());
	DWORD cbDataEnt   = strlen((char *)pbDataEnt)+1;
	DataEnt.pbData = pbDataEnt;
	DataEnt.cbData = cbDataEnt;

	char *dataptr = NULL;
	int   datalen = 0;

	/* open the data to the file */
	FILE *fp = RsDirUtil::rs_fopen(getAutologinFileName(ssl_id).c_str(), "rb");
	if (fp != NULL)
	{
		fseek(fp, 0, SEEK_END);
		datalen = ftell(fp);
		fseek(fp, 0, SEEK_SET);
		dataptr = (char *) rs_malloc(datalen);
        
        	if(dataptr == NULL)
            {
                fclose(fp);
                free(pbDataEnt);
                return false;
            }
		fread(dataptr, 1, datalen, fp);
		fclose(fp);

		/*****
		  std::cerr << "Data loaded from: " << passwdfile;
		  std::cerr << std::endl;

		  std::cerr << "Size :";
		  std::cerr << datalen << std::endl;

		  for(unsigned int i = 0; i < datalen; i++)
		  {
		  std::cerr << std::setw(2) << (int) dataptr[i];
		  std::cerr << " ";
		  }
		  std::cerr << std::endl;
		 *****/
	}
	else
	{
		RsInfo() << "Auto-login: no stored password in "
		         << getAutologinFileName(ssl_id);
		free(pbDataEnt);
		return false;
	}

	BYTE *pbDataInput =(BYTE *) dataptr;
	DWORD cbDataInput = datalen;
	DataIn.pbData = pbDataInput;
	DataIn.cbData = cbDataInput;


	CRYPTPROTECT_PROMPTSTRUCT prom;

	prom.cbSize = sizeof(prom);
	prom.dwPromptFlags = 0;


	bool isDecrypt = CryptUnprotectData(
			&DataIn,
			NULL,
			&DataEnt,  /* entropy.c_str(), */
			NULL,                 // Reserved
			&prom,                 // Opt. Prompt
			0,
			&DataOut);

	if (isDecrypt)
	{
		//std::cerr << "Decrypted size: " << DataOut.cbData;
		//std::cerr << std::endl;
		if (DataOut.cbData == 0 || DataOut.pbData[DataOut.cbData - 1] != '\0')
		{
			std::cerr << "Error: Decrypted Data not a string...";
			std::cerr << std::endl;
			isDecrypt = false;
		}
		else
		{
			//std::cerr << "The decrypted data is: " << DataOut.pbData;
			//std::cerr << std::endl;
			ssl_passwd = (char *) DataOut.pbData;
		}
	}
	else
	{
		std::cerr << "Decryption error!";
		std::cerr << std::endl;
	}

	/* strings to be freed */
	free(pbDataInput);
	free(pbDataEnt);

	/* generated data space, left unset when the decryption failed */
	if (DataOut.pbData) LocalFree(DataOut.pbData);

	return isDecrypt;
#endif
#endif
	/******************************** WINDOWS/UNIX SPECIFIC PART ******************/

	//return false; //never used
}


bool RsLoginHandler::enableAutoLogin(const RsPeerId& ssl_id,const std::string& ssl_passwd)
{
	std::cerr << "RsStoreAutoLogin()" << std::endl;

	/******************************** WINDOWS/UNIX SPECIFIC PART ******************/
#ifndef __HAIKU__
#ifndef WINDOWS_SYS /* UNIX */
#if defined(HAS_GNOME_KEYRING) || defined(__FreeBSD__) || defined(__OpenBSD__)
	if(GNOME_KEYRING_RESULT_OK == gnome_keyring_store_password_sync(&my_schema, NULL, (gchar*)("RetroShare password for SSL Id "+ssl_id.toStdString()).c_str(),(gchar*)ssl_passwd.c_str(),"RetroShare SSL Id",ssl_id.toStdString().c_str(),NULL))
	{
		std::cout << "Stored passwd " << "************************" << " into gnome keyring" << std::endl;
		return true ;
	}
	else
	{
		std::cerr << "Could not store passwd into gnome keyring" << std::endl;
		return false ;
	}
#elif defined(HAS_LIBSECRET)
	if(!libsecret_service_reachable("store"))
		return false;

	// do synchronous store

	GError *error = nullptr;
	secret_password_store_sync (libsecret_get_schema(), SECRET_COLLECTION_DEFAULT,
	                            static_cast<const gchar*>(("RetroShare password for SSL Id " + ssl_id.toStdString()).c_str()),
	                            static_cast<const gchar*>(ssl_passwd.c_str()),
	                            nullptr, &error,
	                            "RetroShare SSL Id", ssl_id.toStdString().c_str(),
	                            NULL);

	if (error) {
		RsErr() << __PRETTY_FUNCTION__
		        << " Could not store passwd using libsecret with"
		        << " error.code=" << error->code
		        << " error.domain=" << error->domain
		        << " error.message=\"" << error->message << "\"" << std::endl;
		if (error->code == 2)
			RsErr() << "Do have a key wallet installed?"  << std::endl
			        << "Like gnome-keyring or other using \"Secret Service\" by DBus." << std::endl;
		g_error_free (error);
		return false;
	}
	std::cout << "Stored passwd " << "************************" << " using libsecret" << std::endl;
	return true;
#else
#ifdef __APPLE__
	/***************** OSX KEYCHAIN ****************/
	//Call SecKeychainAddGenericPassword to add a new password to the keychain:

	std::cerr << "RsStoreAutoLogin() OSX Version!" << std::endl;

	const void *password = ssl_passwd.c_str();
	UInt32 passwordLength = strlen(ssl_passwd.c_str());
	std::string idtemp = ssl_id.toStdString();
	const char *userid = idtemp.c_str();
	UInt32 uidLength = strlen(userid);

	// The Keychain lets the program that made an item read it, and asks the
	// user, twice, when another build of this program does. The item is
	// therefore made again at each store: it belongs to the build that logged
	// in last, which then reads it without a question. The password is not
	// asked for here, so that this lookup needs no authorisation.
	SecKeychainItemRef previousItem = NULL;

	if(SecKeychainFindGenericPassword(NULL, 10, "Retroshare", uidLength, userid, NULL, NULL, &previousItem) == errSecSuccess && previousItem)
	{
		OSStatus deleteStatus = SecKeychainItemDelete(previousItem);
		std::cerr << "RsStoreAutoLogin() SecKeychainItemDelete of the previous item returned: " << deleteStatus << std::endl;
	}
	if(previousItem) CFRelease(previousItem);

	OSStatus status = SecKeychainAddGenericPassword (
			NULL,            // default keychain
			10,              // length of service name
			"Retroshare",    // service name
			uidLength,              // length of account name
			userid,    // account name
			passwordLength,  // length of password
			password,        // pointer to password data
			NULL             // the item reference
			);

	std::cerr << "RsStoreAutoLogin() Call to SecKeychainAddGenericPassword returned: " << status << std::endl;

	if (status != 0)
	{
		std::cerr << "RsStoreAutoLogin() SecKeychainAddGenericPassword Failed" << std::endl;
		return false;
	}
	return true;

	/***************** OSX KEYCHAIN ****************/
#else
#ifdef TODO_CODE_ROTTEN

	/* WARNING: Autologin is inherently unsafe */
	FILE* helpFile = RsDirUtil::rs_fopen(getAutologinFileName.c_str(), "w");

	if(helpFile == NULL){
		std::cerr << "\nRsStoreAutoLogin(): Failed to open help file\n" << std::endl;
		return false;
	}

	/* encrypt help */

	const int DAT_LEN = ssl_passwd.length();
	const int KEY_DAT_LEN = RsInitConfig::load_cert.length();
	unsigned char* key_data = (unsigned char*)RsInitConfig::load_cert.c_str();
	unsigned char* indata = (unsigned char*)ssl_passwd.c_str();
	unsigned char* outdata = new unsigned char[DAT_LEN];

	RC4_KEY* key = new RC4_KEY;
	RC4_set_key(key, KEY_DAT_LEN, key_data);

	RC4(key, DAT_LEN, indata, outdata);


	fprintf(helpFile, "%s", outdata);
	fclose(helpFile);

	delete key;
	delete[] outdata;


	return true;
#endif // TODO_CODE_ROTTEN
#endif // __APPLE__
#endif // HAS_GNOME_KEYRING / HAS_LIBSECRET
#else  /* windows */

	/* Called at every login with "Remember password": the file is rewritten
	 * only when it does not hold this password already, since a file being
	 * written when the machine stops can be found full of zeros at the next
	 * start. */
	std::string stored_passwd;
	if(tryAutoLogin(ssl_id, stored_passwd) && stored_passwd == ssl_passwd)
		return true;

	/* store password encrypted in a file */
	std::string entropy = getSSLPasswdFileName(ssl_id);

	DATA_BLOB DataIn;
	DATA_BLOB DataEnt;
	DATA_BLOB DataOut = { 0, nullptr };
	bool saved = false;
	BYTE *pbDataInput = (BYTE *) strdup(ssl_passwd.c_str());
	DWORD cbDataInput = strlen((char *)pbDataInput)+1;
	BYTE *pbDataEnt   =(BYTE *)  strdup(entropy.c_str());
	DWORD cbDataEnt   = strlen((char *)pbDataEnt)+1;
	DataIn.pbData = pbDataInput;
	DataIn.cbData = cbDataInput;
	DataEnt.pbData = pbDataEnt;
	DataEnt.cbData = cbDataEnt;

	CRYPTPROTECT_PROMPTSTRUCT prom;

	prom.cbSize = sizeof(prom);
	prom.dwPromptFlags = 0;

	/*********
	  std::cerr << "Password (" << cbDataInput << "):";
	  std::cerr << pbDataInput << std::endl;
	  std::cerr << "Entropy (" << cbDataEnt << "):";
	  std::cerr << pbDataEnt   << std::endl;
	 *********/

	if(CryptProtectData(
				&DataIn,
				NULL,
				&DataEnt, /* entropy.c_str(), */
				NULL,                               // Reserved.
				&prom,
				0,
				&DataOut))
	{

		/**********
		  std::cerr << "The encryption phase worked. (";
		  std::cerr << DataOut.cbData << ")" << std::endl;

		  for(unsigned int i = 0; i < DataOut.cbData; i++)
		  {
		  std::cerr << std::setw(2) << (int) DataOut.pbData[i];
		  std::cerr << " ";
		  }
		  std::cerr << std::endl;
		 **********/

		//std::cerr << "Save to: " << passwdfile;
		//std::cerr << std::endl;

		/* save the data to the file */
		FILE *fp = RsDirUtil::rs_fopen(getAutologinFileName(ssl_id).c_str(), "wb");
		if (fp != NULL)
		{
			saved = fwrite(DataOut.pbData, 1, DataOut.cbData, fp) == DataOut.cbData;
			saved = (fclose(fp) == 0) && saved;

			std::cerr << (saved ? "AutoLogin Data saved" : "AutoLogin Data could not be written");
			std::cerr << std::endl;
		}
	}
	else
	{
		std::cerr << "Encryption Failed";
		std::cerr << std::endl;
	}

	free(pbDataInput);
	free(pbDataEnt);
	/* left unset when the encryption failed */
	if (DataOut.pbData) LocalFree(DataOut.pbData);
	return saved;
#endif
	/******************************** WINDOWS/UNIX SPECIFIC PART ******************/

#endif
	/* platforms with no place to store the password */
	return false;
}

bool RsLoginHandler::clearAutoLogin(const RsPeerId& ssl_id)
{
#ifdef HAS_GNOME_KEYRING
	if(GNOME_KEYRING_RESULT_OK == gnome_keyring_delete_password_sync(&my_schema,"RetroShare SSL Id", ssl_id.toStdString().c_str(),NULL))
	{
		std::cout << "Successfully Cleared gnome keyring passwd for SSLID " << ssl_id << std::endl;
		return true ;
	}
	else
	{
		std::cerr << "Could not clear gnome keyring passwd for SSLID " << ssl_id << std::endl;
		return false ;
	}
#elif defined(HAS_LIBSECRET)
	if(!libsecret_service_reachable("clear"))
		return false;

	// do synchronous clear

	GError *error = nullptr;
	gboolean removed = secret_password_clear_sync (libsecret_get_schema(), nullptr, &error,
	                                               "RetroShare SSL Id", ssl_id.toStdString().c_str(),
	                                               NULL);

	if (error) {
		g_error_free (error);
		std::cerr << "Could not clearpasswd for SSLID " << ssl_id << " using libsecret: error" << std::endl;
		return false ;
	} else if (removed == FALSE) {
		std::cerr << "Could not clearpasswd for SSLID " << ssl_id << " using libsecret: false" << std::endl;
		return false ;
	}

	std::cout << "Successfully Cleared passwd for SSLID " << ssl_id << " using libsecret" << std::endl;
	return true ;
#else // HAS_GNOME_KEYRING / HAS_LIBSECRET
  #ifdef __APPLE__

	std::cerr << "clearAutoLogin() OSX Version" << std::endl;
	//Call SecKeychainFindGenericPassword to get a password from the keychain:

	void *passwordData = NULL;
	UInt32 passwordLength = 0;
        std::string idtemp = ssl_id.toStdString();
        const char *userId = idtemp.c_str();
        UInt32 uidLength = strlen(userId);
	SecKeychainItemRef itemRef = NULL;

	OSStatus status = SecKeychainFindGenericPassword (
			NULL,           // default keychain
			10,             // length of service name
			"Retroshare",   // service name
			uidLength,             // length of account name
			userId,   // account name
			&passwordLength,  // length of password
			&passwordData,   // pointer to password data
			&itemRef         // the item reference
			);

	std::cerr << "RsTryAutoLogin() SecKeychainFindGenericPassword returned: " << status << std::endl;

	if (status != 0)
	{
		std::cerr << "clearAutoLogin() Error Finding password " << std::endl;

		/* error */
		if (status == errSecItemNotFound) 
		{ 
			//Is password on keychain?
			std::cerr << "RsTryAutoLogin() Error - Looks like password is not in KeyChain " << std::endl;
		}
	}
	else
	{
		std::cerr << "clearAutoLogin() Password found on KeyChain! " << std::endl;

		OSStatus deleteStatus = SecKeychainItemDelete (itemRef);
		if (deleteStatus != 0)
		{
			std::cerr << "clearAutoLogin() Failed to Delete Password status: " << deleteStatus << std::endl;
		}
		else
		{
			std::cerr << "clearAutoLogin() Deleted Password" << std::endl;
		}
	}

	//Free the data allocated by SecKeychainFindGenericPassword:

	SecKeychainItemFreeContent (
			NULL,           //No attribute data to release
			passwordData    //Release data buffer allocated by SecKeychainFindGenericPassword
			);

	if (itemRef) CFRelease(itemRef);

	return (status == 0);

	/******************** OSX KeyChain stuff *****************************/

  #else // WINDOWS / Generic Linux.
	
	std::string passwdfile = getAutologinFileName(ssl_id) ;

	FILE *fp = RsDirUtil::rs_fopen(passwdfile.c_str(), "wb");

	if (fp != NULL)
	{
		fwrite(" ", 1, 1, fp);
		fclose(fp);
		bool removed = remove(passwdfile.c_str());

		if(removed != 0)
			std::cerr << "RsLoginHandler::clearAutoLogin(): Failed to Removed help file" << std::endl;

		std::cerr << "AutoLogin Data cleared ";
		std::cerr << std::endl;
		return true;
	}

	return false;
  #endif
#endif
}

std::string RsLoginHandler::getAutologinFileName(const RsPeerId& /*ssl_id*/)
{
	return RsAccounts::AccountKeysDirectory() + "/" + "help.dta" ;
}

#endif // RS_AUTOLOGIN
