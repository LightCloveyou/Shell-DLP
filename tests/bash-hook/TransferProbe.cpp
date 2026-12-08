#include <windows.h>
#include <cstdio>
int wmain(int argc, wchar_t** argv) {
    BOOL attached = TRUE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &attached);
    wprintf(L"TRANSFER_EXECUTED debugger=%d\n", IsDebuggerPresent() || attached);
    for (int i = 1; i < argc; ++i)
        wprintf(L"arg[%d]=<%s>\n", i, argv[i]);
    return 0;
}
