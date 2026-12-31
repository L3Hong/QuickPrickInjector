#include <Windows.h>
#include <cstdio>

namespace {

void signal_named_event(const wchar_t* prefix) {
    wchar_t name[128]{};
    swprintf_s(name, L"%s_%lu", prefix, ::GetCurrentProcessId());
    HANDLE hEvent = ::OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
    if (hEvent != nullptr) {
        ::SetEvent(hEvent);
        ::CloseHandle(hEvent);
    }
}

} // namespace

extern "C" __declspec(dllexport) DWORD WINAPI QpiTestExport(LPVOID) {
    signal_named_event(L"Local\\QpiTestExportEvent");
    return 0x51504931; // "QPI1"
}

extern "C" __declspec(dllexport) LRESULT CALLBACK QpiHookProc(int nCode, WPARAM wParam, LPARAM lParam) {
    return ::CallNextHookEx(nullptr, nCode, wParam, lParam);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        ::DisableThreadLibraryCalls(hModule);
        signal_named_event(L"Local\\QpiTestEvent");
    }
    return TRUE;
}
