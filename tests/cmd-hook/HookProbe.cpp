#include <windows.h>
#include <cstdio>
extern "C" __declspec(dllexport) __declspec(noinline) int ProbeValue(int input) {
    volatile int value = input;
    return value * 3 + 1;
}
int wmain(int argc, wchar_t** argv) {
    Sleep(500); // Give the test harness time to acquire a query handle after detach.
    BOOL remote = TRUE;
    bool queried = CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) != FALSE;
    wprintf(L"value=%d debugger=%d remote=%d queried=%d\n", ProbeValue(7), IsDebuggerPresent(), remote, queried);
    if (argc == 2 && wcscmp(argv[1], L"--console-state-probe") == 0) {
        DWORD input{}, output{};
        if (!GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &input) ||
            !GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &output))
            return 4;
        if (!SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), input ^ ENABLE_ECHO_INPUT) ||
            !SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), output ^ ENABLE_WRAP_AT_EOL_OUTPUT) ||
            !SetConsoleCP(437) || !SetConsoleOutputCP(437))
            return 5;
        return 17; // The loader must restore modes/codepages and forward this code.
    }
    for (int i = 1; i < argc; ++i)
        wprintf(L"arg[%d]=<%s>\n", i, argv[i]);
    return !queried || IsDebuggerPresent() || remote ? 3 : 0;
}
