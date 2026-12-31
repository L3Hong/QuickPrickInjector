#include <Windows.h>
#include <cstdio>

int wmain() {
    const DWORD pid = ::GetCurrentProcessId();

    wchar_t stopName[128]{};
    swprintf_s(stopName, L"Local\\QpiStopTarget_%lu", pid);
    HANDLE hStop = ::CreateEventW(nullptr, TRUE, FALSE, stopName);

    // Register a hidden message-only window so SetWindowsHookExW works alongside QueueUserAPC.
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = ::DefWindowProcW;
    wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.lpszClassName = L"QpiTestTargetMsgWindow";
    ::RegisterClassExW(&wc);

    HWND hwnd = ::CreateWindowExW(
        0, wc.lpszClassName, L"QpiTestTarget",
        0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);

    // Signal readiness to test harness.
    wchar_t readyName[128]{};
    swprintf_s(readyName, L"Local\\QpiReadyTarget_%lu", pid);
    if (HANDLE hReady = ::OpenEventW(EVENT_MODIFY_STATE, FALSE, readyName)) {
        ::SetEvent(hReady);
        ::CloseHandle(hReady);
    }

    const ULONGLONG deadline = ::GetTickCount64() + 30000;
    while (::GetTickCount64() < deadline) {
        const DWORD remaining = static_cast<DWORD>(deadline > ::GetTickCount64() ? (deadline - ::GetTickCount64()) : 0);
        const DWORD slice = remaining < 50 ? remaining : 50;
        const DWORD wait = ::MsgWaitForMultipleObjectsEx(
            hStop ? 1 : 0,
            hStop ? &hStop : nullptr,
            slice,
            QS_ALLINPUT,
            MWMO_ALERTABLE);
        if (wait == WAIT_OBJECT_0 && hStop != nullptr) {
            break;
        }
        MSG msg{};
        while (::PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            ::TranslateMessage(&msg);
            ::DispatchMessageW(&msg);
        }
    }

    if (hwnd) ::DestroyWindow(hwnd);
    if (hStop) ::CloseHandle(hStop);
    return 0;
}
