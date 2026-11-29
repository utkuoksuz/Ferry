#ifndef FERRY_SETUP_H
#define FERRY_SETUP_H
#include "ferry.h"
#define CONTROLLER_CHARS 192
#define STAGED_PACKAGE L"Ferry.package.exe"
#define UNINSTALL_KEY L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Ferry.Service"
DWORD update_startup(BOOL enabled);
void clear_ui_preferences(void);
DWORD service_query(SERVICE_STATUS_PROCESS *status);
DWORD service_start_mode(BOOL enabled);
DWORD service_manage(BOOL restart);
#endif
