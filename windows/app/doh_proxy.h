#ifndef FERRY_DOH_PROXY_H
#define FERRY_DOH_PROXY_H

#include "ferry.h"

DWORD doh_proxy_start(BOOL *ipv6_ready);
void doh_proxy_stop(void);
BOOL doh_proxy_running(void);
BOOL doh_proxy_has_ipv6(void);
DWORD doh_proxy_probe(void);

#endif
