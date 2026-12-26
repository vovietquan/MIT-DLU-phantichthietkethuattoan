/* MinGW-w64: gcc -O2 -municode -mwindows launcher.c -o DemoChuong4.exe */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>
int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, PWSTR args, int show) {
    WCHAR folder[32768], exe[32768], cmd[32768];
    DWORD n = GetModuleFileNameW(NULL, folder, 32768);
    WCHAR *end;
    if (!n || n >= 32700 || !(end = wcsrchr(folder, L'\\'))) return 2;
    *end = 0;
    if (swprintf(exe, 32768, L"%ls\\runtime\\pythonw.exe", folder) < 0) return 2;
    BOOL test = wcscmp(args, L"--selftest") == 0;
    if (swprintf(cmd, 32768, L"\"%ls\" -E -s -B app\\demo_chuong4.py%ls", exe, test ? L" --selftest" : L"") < 0) return 2;
    STARTUPINFOW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.cb = sizeof(si);
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, folder, &si, &pi)) {
        if (!test) MessageBoxW(NULL,L"Không tìm thấy môi trường Python. Hãy giải nén cả thư mục demo.",L"Demo Chương 4",MB_ICONERROR);
        return 3;
    }
    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD status = 1;
    GetExitCodeProcess(pi.hProcess,&status);
    CloseHandle(pi.hProcess);
    if (status && !test) MessageBoxW(NULL,L"Hãy mở Chay_demo_co_cua_so_lenh.bat để xem chi tiết lỗi.",L"Demo Chương 4",MB_ICONERROR);
    return (int)status;
}
