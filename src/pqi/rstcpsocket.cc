/******************************* BEGIN WINDOWS/UNIX SPECIFIC PART ******************/
#ifndef WINDOWS_SYS
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <netinet/in.h>
#else
#include <ws2tcpip.h>
// Missing defines in MinGW
#ifndef MSG_WAITALL
#define MSG_WAITALL 8
#endif
#endif
/********************************* END WINDOWS/UNIX SPECIFIC PART ******************/
#include <string.h>
#include <iostream>

#include "rstcpsocket.h"
#include "pqi/pqinetwork.h"

RsTcpSocket::RsTcpSocket(const std::string& tcp_address,uint16_t tcp_port)
    :RsFdBinInterface(0, true),mState(DISCONNECTED),mConnectAddress(tcp_address),mConnectPort(tcp_port),mSocket(-1)
{
}

RsTcpSocket::RsTcpSocket()
    :RsFdBinInterface(0, true),mState(DISCONNECTED),mConnectAddress("0.0.0.0"),mConnectPort(0),mSocket(-1)
{
}

bool RsTcpSocket::connect(const std::string& tcp_address,uint16_t tcp_port)
{
    close();

    mConnectPort = tcp_port;
    mConnectAddress = tcp_address;

    return connect();
}
bool RsTcpSocket::connect()
{
    close();

    int CreateSocket = 0;
    char dataReceived[1024];
    struct sockaddr_in ipOfServer;

    memset(dataReceived, '0' ,sizeof(dataReceived));

    if((CreateSocket = socket(AF_INET, SOCK_STREAM, 0))< 0)
    {
        printf("Socket not created \n");
        return false;
    }
    ipOfServer.sin_family = AF_INET;
    ipOfServer.sin_port = htons(mConnectPort);
    ipOfServer.sin_addr.s_addr = inet_addr(mConnectAddress.c_str());

    if(::connect(CreateSocket, (struct sockaddr *)&ipOfServer, sizeof(ipOfServer))<0)
    {
        printf("Connection failed due to port and ip problems, or server is not available. Socket=%d,ConnectPort=%d,ConnectAddress=%s Errno=%d\n",CreateSocket,mConnectPort,mConnectAddress.c_str(),errno);
        unix_close(CreateSocket);
        return false;
    }
    unix_fcntl_nonblock(CreateSocket);
    setSocket(CreateSocket);

    mSocket = CreateSocket;
    mState = CONNECTED;

    return true;
}

int RsTcpSocket::close()
{
    // Taken out first: the thread of the socket and its owner may both call this, the descriptor is closed once.
    const int s = mSocket.exchange(-1);

    if(s < 0)
        return 1;

    RsFdBinInterface::close();
    mState = DISCONNECTED;

    return !unix_close(s);
}

RsThreadedTcpSocket::RsThreadedTcpSocket(const std::string& tcp_address,uint16_t tcp_port)
    : RsTcpSocket(tcp_address,tcp_port)
{
}
RsThreadedTcpSocket::RsThreadedTcpSocket() : RsTcpSocket()
{
}
void RsThreadedTcpSocket::run()
{
    mRunThread = std::this_thread::get_id();

    while(!shouldStop() && connectionState() == CONNECTED)
    {
        tick();

        if(!netstatus())	// closed by the other side
            close();

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    RsWarn() << "Connection to " << connectAddress() << ":" << connectPort() << " is now closed.";
}

int RsThreadedTcpSocket::close()
{
    // The thread that reads the socket ends before the descriptor is given back to the system.
    if(isRunning() && mRunThread.load() != std::this_thread::get_id())
        fullstop();

    return RsTcpSocket::close();
}

RsThreadedTcpSocket::~RsThreadedTcpSocket()
{
    fullstop();   // fully wait for stopping.

    close();
}
