#include "../app/ui.h"
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static INT_PTR CALLBACK test_dialog(HWND dialog, UINT message, WPARAM w, LPARAM l)
{
    (void)dialog;
    (void)w;
    (void)l;
    return message == WM_INITDIALOG;
}

static BOOL controls_fit(HWND dialog)
{
    RECT client;
    if (!GetClientRect(dialog, &client)) return FALSE;
    BOOL fit = TRUE;
    for (HWND child = GetWindow(dialog, GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT)) {
        RECT control;
        if (!GetWindowRect(child, &control)) return FALSE;
        MapWindowPoints(HWND_DESKTOP, dialog, (POINT *)&control, 2);
        if (control.left < 0 || control.top < 0 ||
            control.right > client.right || control.bottom > client.bottom) {
            fprintf(stderr, "Control %d exceeds the client area at %u DPI.\n",
                GetDlgCtrlID(child), GetDpiForWindow(dialog));
            fit = FALSE;
        }
    }
    return fit;
}

static BOOL check_label(HWND window, int id, const wchar_t *expected)
{
    wchar_t label[128];
    if (GetDlgItemTextW(window, id, label, ARRAYSIZE(label)) && !wcscmp(label, expected))
        return TRUE;
    fprintf(stderr, "Unexpected resource text for control %d.\n", id);
    return FALSE;
}

int wmain(void)
{
    INITCOMMONCONTROLSEX controls = {.dwSize = sizeof controls,
        .dwICC = ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES};
    if (!InitCommonControlsEx(&controls)) return EXIT_FAILURE;

    static const int dialogs[] = {DLG_MAIN, DLG_ADVANCED, DLG_RUNNING, DLG_PROPERTIES, DLG_LOGS};
    BOOL ok = TRUE;
    for (size_t i = 0; i < ARRAYSIZE(dialogs); ++i) {
        int id = dialogs[i];
        HWND dialog = CreateDialogParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(id),
            NULL, test_dialog, 0);
        if (!dialog) {
            fprintf(stderr, "Creating dialog %d failed (%lu).\n", id, GetLastError());
            return EXIT_FAILURE;
        }
        LONG_PTR style = GetWindowLongPtrW(dialog, GWL_STYLE);
        if ((style & WS_CAPTION) != WS_CAPTION || (style & (WS_CHILD | DS_CONTROL))) {
            fprintf(stderr, "Dialog %d is missing its top-level window style.\n", id);
            ok = FALSE;
        }
        HMENU menu = GetSystemMenu(dialog, FALSE);
        UINT close = menu ? GetMenuState(menu, SC_CLOSE, MF_BYCOMMAND) : (UINT)-1;
        if (!(style & WS_SYSMENU) || close == (UINT)-1 || (close & (MF_GRAYED | MF_DISABLED))) {
            fprintf(stderr, "Dialog %d is missing its enabled native Close command.\n", id);
            ok = FALSE;
        }
        if (!controls_fit(dialog)) ok = FALSE;
        if (id == DLG_MAIN && !check_label(dialog, UI_STATE, L"Connecting\u2026")) ok = FALSE;
        if (id == DLG_ADVANCED && !check_label(dialog, ADV_EXPORT, L"Export diagnostics\u2026")) ok = FALSE;
        if (id == DLG_PROPERTIES && !check_label(dialog, PROP_SWITCH, L"Change matching rule\u2026")) ok = FALSE;
        if (id == DLG_LOGS && !check_label(dialog, LOG_EXPORT, L"Export\u2026")) ok = FALSE;
        if (id == DLG_MAIN) printf("Checking desktop dialog resources at %u DPI.\n", GetDpiForWindow(dialog));
        DestroyWindow(dialog);
    }
    if (!ok) return EXIT_FAILURE;
    puts("All five dialogs have a native Close command, contained controls, and correctly encoded labels.");
    return EXIT_SUCCESS;
}
