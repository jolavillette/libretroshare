#ifndef PQISSLI2PSAM3_H
#define PQISSLI2PSAM3_H

#include <memory>

#include "pqi/pqissl.h"
#include "services/autoproxy/rsautoproxymonitor.h"
#include "services/autoproxy/p3i2psam3.h"

// Use a state machine as the whole pqi code is designed around them and some operation (like lookup) might be blocking
enum class pqisslSam3State : uint8_t {
	NONE = 0,
	DO_LOOKUP,
	WAIT_LOOKUP,
	DO_CONNECT,
	WAIT_CONNECT,
	DONE
};

class pqissli2psam3 : public pqissl, public autoProxyCallback
{
public:
	pqissli2psam3(pqissllistener *l, PQInterface *parent, p3LinkMgr *lm);
	virtual ~pqissli2psam3();

	// NetInterface interface
public:
	bool connect_parameter(uint32_t type, const std::string &value);

	// pqissl interface
protected:
	int Initiate_Connection();
	int net_internal_close(int fd);

	// autoProxyCallback interface
public:
	void taskFinished(taskTicket *&ticket);

private:
	bool setupSocket();

	/// Starts a task whose result is given to taskFinished(), or cleaned up if
	/// this object has been deleted in the meantime.
	void startTask(autoProxyTask::autoProxyTask_enum task, void *data);

public:
	/// Shared with the running tasks, which can outlive this object.
	struct TaskOwner
	{
		explicit TaskOwner(pqissli2psam3 *o) : mMtx("pqissli2psam3 owner"), mOwner(o) {}
		RsMutex mMtx; // taken before mSslMtx
		pqissli2psam3 *mOwner;
	};

private:
	pqisslSam3State mState;
	std::string mI2pAddrB32;
	std::string mI2pAddrLong;

	Sam3Connection *mConn;
	std::shared_ptr<TaskOwner> mTaskOwner;
};

#endif // PQISSLI2PSAM3_H
