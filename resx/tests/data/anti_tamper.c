/*
 * Public test sample: a launcher that requests the Windows 11 process isolation
 * (anti-tamper) policy through UpdateProcThreadAttribute, plus a parent-process call
 * that must not be reported. Tests only read it. The SDK does not yet declare the
 * attribute or its 28-byte policy structure.
 *
 * Built by build.ps1 in this directory (/W4 /WX /O2 /GS /guard:cf).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#ifndef PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION
#define PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION ProcThreadAttributeValue(36, FALSE, TRUE, FALSE)
#endif

typedef struct ISOLATION_POLICY {
    BYTE opaque[28];
} ISOLATION_POLICY;

/* Inlined into each caller so the attribute is a constant at every call site. */
static __forceinline BOOL Launch(LPWSTR command, DWORD_PTR attribute, PVOID value, SIZE_T size) {
    BYTE storage[128];
    SIZE_T length = sizeof(storage);
    LPPROC_THREAD_ATTRIBUTE_LIST list = (LPPROC_THREAD_ATTRIBUTE_LIST)storage;
    STARTUPINFOEXW startup = {0};
    PROCESS_INFORMATION process = {0};
    BOOL created;
    if (!InitializeProcThreadAttributeList(list, 1, 0, &length)) {
        return FALSE;
    }
    if (!UpdateProcThreadAttribute(list, 0, attribute, value, size, NULL, NULL)) {
        DeleteProcThreadAttributeList(list);
        return FALSE;
    }
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = list;
    created = CreateProcessW(NULL, command, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT,
        NULL, NULL, &startup.StartupInfo, &process);
    DeleteProcThreadAttributeList(list);
    if (created) {
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    return created;
}

__declspec(noinline) static BOOL LaunchIsolated(LPWSTR command) {
    static ISOLATION_POLICY policy = {{1}};
    return Launch(command, PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION, &policy, sizeof(policy));
}

/* Control: the same API with an ordinary attribute. */
__declspec(noinline) static BOOL LaunchWithParent(LPWSTR command, HANDLE parent) {
    return Launch(command, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &parent, sizeof(parent));
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 2) {
        return 1;
    }
    return argc > 2 ? LaunchWithParent(argv[1], GetCurrentProcess()) : LaunchIsolated(argv[1]);
}