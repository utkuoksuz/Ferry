#ifndef FERRY_IPC_H
#define FERRY_IPC_H
#include "ferry.h"
#include "setup.h"

typedef DWORD (*IpcHandler)(const Request *, Reply *);
HANDLE ipc_create(const wchar_t *controller);
DWORD ipc_listen(HANDLE pipe, HANDLE stop, const wchar_t *controller, IpcHandler handler);
#endif
