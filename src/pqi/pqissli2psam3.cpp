#include "pqissli2psam3.h"

#include <libsam3.h>

RS_SET_CONTEXT_DEBUG_LEVEL(2)

static constexpr int pqiDone  =  1;
static constexpr int pqiWait  =  0;
static constexpr int pqiError = -1;

pqissli2psam3::pqissli2psam3(pqissllistener *l, PQInterface *parent, p3LinkMgr *lm)
    : pqissl(l, parent, lm), mState(pqisslSam3State::NONE), mI2pAddrB32(), mI2pAddrLong()
{
	RS_DBG4();
	mConn = nullptr;
	mTaskOwner = std::make_shared<TaskOwner>(this);
}

pqissli2psam3::~pqissli2psam3()
{
	{
		// waits for a result being delivered, no other one will be
		RsMutex& ownerMtx = mTaskOwner->mMtx;
		RS_STACK_MUTEX(ownerMtx);
		mTaskOwner->mOwner = nullptr;
	}

	// here and not in ~pqissl(), which does not call our net_internal_close()
	stoplistening();
	reset();

	RS_STACK_MUTEX(mSslMtx);
	if (mConn) // connected, but not used yet
		net_internal_close(mConn->fd);
}

namespace {

/// Receives the result of one task, then deletes itself.
class SamTaskRelay final : public autoProxyCallback
{
public:
	explicit SamTaskRelay(const std::shared_ptr<pqissli2psam3::TaskOwner>& owner)
	    : mTaskOwner(owner) {}

	void taskFinished(taskTicket *&ticket) override
	{
		{
			RsMutex& ownerMtx = mTaskOwner->mMtx;
			RS_STACK_MUTEX(ownerMtx);
			if (mTaskOwner->mOwner)
				mTaskOwner->mOwner->taskFinished(ticket);
		}
		if (ticket) cleanUp(ticket);
		delete this;
	}

private:
	void cleanUp(taskTicket *&ticket)
	{
		if (ticket->task == autoProxyTask::lookupKey)
			delete static_cast<i2p::address*>(ticket->data);
		else if (ticket->task == autoProxyTask::establishConnection)
		{
			auto wrapper = static_cast<samEstablishConnectionWrapper*>(ticket->data);
			if (ticket->result == autoProxyStatus::ok && wrapper->connection)
			{
				unix_close(wrapper->connection->fd);
				rsAutoProxyMonitor::taskAsync(
				            autoProxyType::I2PSAM3, autoProxyTask::closeConnection,
				            new SamTaskRelay(mTaskOwner), wrapper->connection );
			}
			delete wrapper;
		}
		delete ticket;
		ticket = nullptr;
	}

	std::shared_ptr<pqissli2psam3::TaskOwner> mTaskOwner;
};

} // namespace

void pqissli2psam3::startTask(autoProxyTask::autoProxyTask_enum task, void *data)
{
	rsAutoProxyMonitor::taskAsync(autoProxyType::I2PSAM3, task, new SamTaskRelay(mTaskOwner), data);
}

bool pqissli2psam3::connect_parameter(uint32_t type, const std::string &value)
{
	RS_DBG4();

	if (type == NET_PARAM_CONNECT_DOMAIN_ADDRESS)
	{
		RS_DBG1("got addr:", value);
		RS_STACK_MUTEX(mSslMtx);
		// A new address means a new destination: drop the cached long key so
		// that the next attempt looks it up instead of reaching the old one.
		if (value != mI2pAddrB32)
			mI2pAddrLong.clear();
		mI2pAddrB32 = value;
		return true;
	}

	return pqissl::connect_parameter(type, value);
}

int pqissli2psam3::Initiate_Connection()
{
	RS_DBG4();

	if(waiting != WAITING_DELAY)
	{
		RS_ERR("Already Attempt in Progress!");
		return pqiError;
	}

	switch (mState) {
	case(pqisslSam3State::NONE):
		RS_DBG2("NONE");
	{
		if(mConn) {
			// how did we end up here?
			RS_ERR("state is NONE but a connection is existing?!");
		}
		mConn = 0;
		// get SAM session
		mConn = 0;
		samSettings ss;
		ss.session = nullptr;
		rsAutoProxyMonitor::taskSync(autoProxyType::I2PSAM3, autoProxyTask::getSettings, static_cast<void*>(&ss));

		if (!!ss.session) {
			RS_DBG3("NONE->DO_LOOKUP");
			mState = pqisslSam3State::DO_LOOKUP;
		} else {
			RS_DBG3("NONE->DO_LOOKUP NOPE", ss.session);
		}
	}
		break;
	case(pqisslSam3State::DO_LOOKUP):
		RS_DBG1("DO_LOOKUP");

		if (!mI2pAddrLong.empty()) {
			// skip lookup: the key is cached for the current base32 address and
			// dropped by connect_parameter() when that address changes.
			// Go straight to DO_CONNECT: WAIT_LOOKUP waits for a lookup task
			// that was never started, so every reconnection after the first
			// one stalled there for ever.
			mState = pqisslSam3State::DO_CONNECT;
			break;
		}

	{
		i2p::address *addr = new i2p::address;
		addr->clear();
		addr->base32 = mI2pAddrB32;
		startTask(autoProxyTask::lookupKey, addr);
	}
		mState = pqisslSam3State::WAIT_LOOKUP;
		break;
	case(pqisslSam3State::DO_CONNECT):
		RS_DBG2("DO_CONNECT");

	{
		auto wrapper = new samEstablishConnectionWrapper();
		wrapper->address.clear();
		wrapper->address.publicKey = mI2pAddrLong;
		wrapper->connection = nullptr;

		startTask(autoProxyTask::establishConnection, wrapper);
	}
		mState = pqisslSam3State::WAIT_CONNECT;
		break;
	case(pqisslSam3State::DONE):
		RS_DBG2("DONE");

		if (setupSocket())
			return pqiDone;
		return pqiError;

	/* waiting */
	case(pqisslSam3State::WAIT_LOOKUP):
		RS_DBG3("WAIT_LOOKUP");
		break;
	case(pqisslSam3State::WAIT_CONNECT):
		RS_DBG3("WAIT_CONNECT");
		break;
	}
	return pqiWait;
}

int pqissli2psam3::net_internal_close(int fd)
{
	RS_DBG4();

	// Neither the current link nor ours: a refused incoming connection.
	if (fd != sockfd && !(mConn && fd == mConn->fd))
		return pqissl::net_internal_close(fd);

	// fd is a link the friend opened, and ours was not used yet: close it too,
	// closeConnection only frees the struct.
	if (mConn && fd != mConn->fd)
		unix_close(mConn->fd);

	// now to the actuall closing
	int ret = pqissl::net_internal_close(fd);

	if (mConn) // none for a link the friend opened
		startTask(autoProxyTask::closeConnection, mConn);

	// finally cleanup
	mConn = 0;
	mState = pqisslSam3State::NONE;

	return ret;
}

void pqissli2psam3::taskFinished(taskTicket *&ticket)
{
	RS_DBG4();

	if (ticket->task == autoProxyTask::lookupKey)
	{
		// Result of an attempt given up since: the relay cleans it up.
		RS_STACK_MUTEX(mSslMtx);
		if (mState != pqisslSam3State::WAIT_LOOKUP)
			return;
	}

	switch (ticket->task) {
	case autoProxyTask::lookupKey:
	{
		auto addr = static_cast<i2p::address*>(ticket->data);

		RS_STACK_MUTEX(mSslMtx);
		if (ticket->result == autoProxyStatus::ok && addr->base32 != mI2pAddrB32) {
			// The address changed while this lookup ran: its key is the old
			// destination's, look the new one up instead.
			mState = pqisslSam3State::DO_LOOKUP;
		} else if (ticket->result == autoProxyStatus::ok) {
			mI2pAddrLong = addr->publicKey;
			mState = pqisslSam3State::DO_CONNECT;
		} else {
			// Leave WAIT_LOOKUP too: staying there made every later
			// attempt wait for a task that would never come back.
			mState = pqisslSam3State::NONE;
			waiting = WAITING_FAIL_INTERFACE;
		}

		delete addr;
		ticket->data = nullptr;
		addr = nullptr;
	}
		break;
	case autoProxyTask::establishConnection:
	{
		auto wrapper = static_cast<struct samEstablishConnectionWrapper*>(ticket->data);

		RS_STACK_MUTEX(mSslMtx);

		// Result of an attempt given up since: the relay cleans it up.
		if (mConn || mState != pqisslSam3State::WAIT_CONNECT)
			return;

		if (ticket->result == autoProxyStatus::ok) {
			mConn = wrapper->connection;
			mState = pqisslSam3State::DONE;
		} else {
			// Same as above for WAIT_CONNECT. The looked-up key is kept, so
			// the next attempt skips the lookup.
			mState = pqisslSam3State::NONE;
			waiting = WAITING_FAIL_INTERFACE;
		}

		delete wrapper;
		ticket->data = nullptr;
		wrapper = nullptr;
	}
		break;
	case autoProxyTask::closeConnection:
		// nothing to do here
		break;
	default:
		RS_WARN("unkown task", ticket->task);
	}

	// clean up!
	delete ticket;
	ticket = nullptr;
}

bool pqissli2psam3::setupSocket()
{
	/*
	 * This function contains the generis part from pqissl::Initiate_Connection()
	 */
	int err;
	int osock = mConn->fd;

	err = unix_fcntl_nonblock(osock);
	if (err < 0)
	{
		RS_ERR("Cannot make socket NON-Blocking:", err);

		waiting = WAITING_FAIL_INTERFACE;
		net_internal_close(osock);
		return false;
	}

	// Outgoing I2P links skip pqissl::Initiate_Connection(), where peer sockets
	// get TCP_NODELAY: the SAM data socket is a plain TCP socket too.
	// Not fatal: without it the link only runs with Nagle, as it always did.
	unix_tcp_nodelay(osock);

#ifdef WINDOWS_SYS
	/* Set TCP buffer size for Windows systems */

	int sockbufsize = 0;
	int size = sizeof(int);

	err = getsockopt(osock, SOL_SOCKET, SO_RCVBUF, (char *)&sockbufsize, &size);
#ifdef PQISSL_DEBUG
	if (err == 0) {
		std::cerr << "pqissl::Initiate_Connection: Current TCP receive buffer size " << sockbufsize << std::endl;
	} else {
		std::cerr << "pqissl::Initiate_Connection: Error getting TCP receive buffer size. Error " << err << std::endl;
	}
#endif

	sockbufsize = 0;

	err = getsockopt(osock, SOL_SOCKET, SO_SNDBUF, (char *)&sockbufsize, &size);
#ifdef PQISSL_DEBUG
	if (err == 0) {
		std::cerr << "pqissl::Initiate_Connection: Current TCP send buffer size " << sockbufsize << std::endl;
	} else {
		std::cerr << "pqissl::Initiate_Connection: Error getting TCP send buffer size. Error " << err << std::endl;
	}
#endif

	sockbufsize = WINDOWS_TCP_BUFFER_SIZE;

	err = setsockopt(osock, SOL_SOCKET, SO_RCVBUF, (char *)&sockbufsize, sizeof(sockbufsize));
#ifdef PQISSL_DEBUG
	if (err == 0) {
		std::cerr << "pqissl::Initiate_Connection: TCP receive buffer size set to " << sockbufsize << std::endl;
	} else {
		std::cerr << "pqissl::Initiate_Connection: Error setting TCP receive buffer size. Error " << err << std::endl;
	}
#endif

	err = setsockopt(osock, SOL_SOCKET, SO_SNDBUF, (char *)&sockbufsize, sizeof(sockbufsize));
#ifdef PQISSL_DEBUG
	if (err == 0) {
		std::cerr << "pqissl::Initiate_Connection: TCP send buffer size set to " << sockbufsize << std::endl;
	} else {
		std::cerr << "pqissl::Initiate_Connection: Error setting TCP send buffer size. Error " << err << std::endl;
	}
#endif
#endif // WINDOWS_SYS


	mTimeoutTS = time(NULL) + mConnectTimeout;
	//std::cerr << "Setting Connect Timeout " << mConnectTimeout << " Seconds into Future " << std::endl;

	waiting = WAITING_SOCK_CONNECT;
	sockfd = osock;

	return true;
}
