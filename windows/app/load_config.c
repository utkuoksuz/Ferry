#include <windows.h>
#include <stddef.h>

/* Used by the PE linker for the imports resolved before wWinMain.
 * DependentLoadFlags follows CSDVersion. Older MinGW-w64 headers name it
 * Reserved1, so set it by offset to build with either header version. */
#define CONFIG_SIZE sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64)
#define LOAD_FLAGS_OFFSET (offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, CSDVersion) + sizeof(WORD))
_Static_assert(LOAD_FLAGS_OFFSET == 78, "PE32+ load configuration layout");

const union {
    IMAGE_LOAD_CONFIG_DIRECTORY64 config;
    BYTE bytes[CONFIG_SIZE];
} _load_config_used = {.bytes = {
    [0] = CONFIG_SIZE & 0xff, [1] = (CONFIG_SIZE >> 8) & 0xff,
    [LOAD_FLAGS_OFFSET] = LOAD_LIBRARY_SEARCH_SYSTEM32 & 0xff,
    [LOAD_FLAGS_OFFSET + 1] = (LOAD_LIBRARY_SEARCH_SYSTEM32 >> 8) & 0xff,
}};
