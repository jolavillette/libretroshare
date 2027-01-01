#include <atomic>
#include <string>
#include <thread>
#include "util/rsthreads.h"
#include "pqi/pqifdbin.h"

class RsTcpSocket: public RsFdBinInterface
{
public:
    RsTcpSocket(const std::string& tcp_address,uint16_t tcp_port);
    RsTcpSocket();
    virtual ~RsTcpSocket() { RsTcpSocket::close(); }

    enum State: uint8_t {
        UNKNOWN      = 0x00,
        DISCONNECTED = 0x01,
        CONNECTED    = 0x02
    };

    // Return true when OK, false otherwise.
    bool connect();

    bool connect(const std::string& tcp_address,uint16_t tcp_port);

    // Returns 1 when OK, 0 otherwise.
    int close() override;

    State connectionState() const { return mState; }
    const std::string& connectAddress() const { return mConnectAddress ; }
    uint16_t connectPort() const { return mConnectPort ; }

private:
    State       mState;
    std::string mConnectAddress;
    uint16_t    mConnectPort;
    std::atomic<int> mSocket;	// -1 when there is none
};

class RsThreadedTcpSocket: public RsTcpSocket, public RsThread
{
public:
    RsThreadedTcpSocket(const std::string& tcp_address,uint16_t tcp_port);
    RsThreadedTcpSocket();
    virtual ~RsThreadedTcpSocket();

    virtual void run() override;

    // Waits for the thread to end, except when it is the caller.
    int close() override;

private:
    std::atomic<std::thread::id> mRunThread;
};

