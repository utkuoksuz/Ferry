#ifndef FERRY_DIVERT_H
#define FERRY_DIVERT_H

#include "ferry.h"
#include "windivert.h"

typedef struct {
    HMODULE module;
    __typeof__(&WinDivertOpen) open;
    __typeof__(&WinDivertRecv) recv;
    __typeof__(&WinDivertSend) send;
    __typeof__(&WinDivertShutdown) shutdown;
    __typeof__(&WinDivertClose) close;
    __typeof__(&WinDivertSetParam) set_param;
    __typeof__(&WinDivertHelperCalcChecksums) checksum;
    __typeof__(&WinDivertHelperParsePacket) parse;
    __typeof__(&WinDivertHelperHtonIPv6Address) host_to_network6;
    __typeof__(&WinDivertHelperCompileFilter) compile;
    __typeof__(&WinDivertHelperEvalFilter) evaluate;
} Divert;

enum { RESOURCE_DLL = 101, RESOURCE_DRIVER, RESOURCE_LICENSE, RESOURCE_NOTICE, RESOURCE_DIVERT_LICENSE };
DWORD verify_resources(void);
DWORD install_resources(void);
DWORD load_divert(Divert *api, BOOL installed);
#endif
