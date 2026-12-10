/* Public behavior sample: a launcher that asks for the Windows 11 process
 * isolation (anti-tamper) policy, plus a parent-process control that must not be
 * reported. RESX only reads it; tests never run it. The SDK does not yet declare
 * the attribute or its 28-byte policy structure.
 *
 * cl /nologo /W4 /WX /O2 /GS /guard:cf anti_tamper.c /link /DEBUG:NONE */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#ifndef PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION
#define PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION ProcThreadAttributeValue(36, FALSE, TRUE, FALSE)
#endif

typedef struct RESX_SECURITY_ISOLATION_CONFIGURATION {
    BYTE opaque[28];
} RESX_SECURITY_ISOLATION_CONFIGURATION;

static BOOL Launch(LPWSTR command, DWORD_PTR attribute, PVOID value, SIZE_T size) {
    BYTE storage[128];
    SIZE_T length = sizeof(storage);
    LPPROC_THREAD_ATTRIBUTE_LIST list = (LPPROC_THREAD_ATTRIBUTE_LIST)storage;
    STARTUPINFOEXW startup = {0};
    PROCESS_INFORMATION process = {0};
    if (!InitializeProcThreadAttributeList(list, 1, 0, &length)
        || !UpdateProcThreadAttribute(list, 0, attribute, value, size, NULL, NULL)) {
        return FALSE;
    }
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = list;
    BOOL created = CreateProcessW(NULL, command, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT,
        NULL, NULL, &startup.StartupInfo, &process);
    DeleteProcThreadAttributeList(list);
    return created;
}

__declspec(noinline) static BOOL LaunchIsolated(LPWSTR command) {
    static RESX_SECURITY_ISOLATION_CONFIGURATION policy = {{1}};
    BYTE storage[128];
    SIZE_T length = sizeof(storage);
    LPPROC_THREAD_ATTRIBUTE_LIST list = (LPPROC_THREAD_ATTRIBUTE_LIST)storage;
    STARTUPINFOEXW startup = {0};
    PROCESS_INFORMATION process = {0};
    if (!InitializeProcThreadAttributeList(list, 1, 0, &length)
        || !UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION,
               &policy, sizeof(policy), NULL, NULL)) {
        return FALSE;
    }
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = list;
    BOOL created = CreateProcessW(NULL, command, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT,
        NULL, NULL, &startup.StartupInfo, &process);
    DeleteProcThreadAttributeList(list);
    return created;
}

/* Control: the same API with an ordinary attribute must not be reported. */
__declspec(noinline) static BOOL LaunchWithParent(LPWSTR command, HANDLE parent) {
    return Launch(command, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &parent, sizeof(parent));
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 2) {
        return 1;
    }
    return argc > 2 ? LaunchWithParent(argv[1], GetCurrentProcess()) : LaunchIsolated(argv[1]);
}
