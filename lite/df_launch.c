/* Starts Dwarf Fortress.exe suspended, injects an acceleration DLL, resumes,
 * waits for exit, and returns DF's exit code. The DF exe on disk is never modified.
 *
 * Usage: df_launch <df_dir> <dll_path> [df args...]
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: df_launch <df_dir> <dll> [args...]\n");
        return 2;
    }

    char exe[MAX_PATH];
    char cmd[8192];
    int n = snprintf(exe, sizeof(exe), "%s\\Dwarf Fortress.exe", argv[1]);
    if (n < 0 || (size_t)n >= sizeof(exe)) {
        fprintf(stderr, "df_dir path too long\n");
        return 2;
    }

    size_t pos = 0;
    int w = snprintf(cmd + pos, sizeof(cmd) - pos, "\"%s\"", exe);
    if (w < 0 || pos + (size_t)w >= sizeof(cmd)) {
        fprintf(stderr, "command line too long\n");
        return 2;
    }
    pos += (size_t)w;

    for (int i = 3; i < argc; i++) {
        const char *arg = argv[i];
        int need_quote = (strchr(arg, ' ') != NULL || strchr(arg, '\t') != NULL || arg[0] == '\0');
        w = snprintf(cmd + pos, sizeof(cmd) - pos, need_quote ? " \"%s\"" : " %s", arg);
        if (w < 0 || pos + (size_t)w >= sizeof(cmd)) {
            fprintf(stderr, "command line too long\n");
            return 2;
        }
        pos += (size_t)w;
    }

    STARTUPINFOA si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, argv[1], &si, &pi)) {
        fprintf(stderr, "CreateProcess failed (%lu)\n", GetLastError());
        return 3;
    }

    size_t dll_len = strlen(argv[2]) + 1;
    void *remote = VirtualAllocEx(pi.hProcess, NULL, dll_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        fprintf(stderr, "VirtualAllocEx failed (%lu)\n", GetLastError());
        TerminateProcess(pi.hProcess, 4);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 4;
    }
    if (!WriteProcessMemory(pi.hProcess, remote, argv[2], dll_len, NULL)) {
        fprintf(stderr, "WriteProcessMemory failed (%lu)\n", GetLastError());
        TerminateProcess(pi.hProcess, 4);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 4;
    }

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    LPTHREAD_START_ROUTINE loadlib = (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(k32, "LoadLibraryA");
    HANDLE th = CreateRemoteThread(pi.hProcess, NULL, 0, loadlib, remote, 0, NULL);
    if (!th) {
        fprintf(stderr, "CreateRemoteThread failed (%lu)\n", GetLastError());
        TerminateProcess(pi.hProcess, 4);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 4;
    }

    DWORD wr = WaitForSingleObject(th, 20000);
    DWORD lr = 0;
    GetExitCodeThread(th, &lr);
    CloseHandle(th);
    VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);

    if (wr != WAIT_OBJECT_0 || lr == 0) {
        fprintf(stderr, "LoadLibrary failed (wait=%lu, exit=0x%lx)\n", wr, lr);
        TerminateProcess(pi.hProcess, 5);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 5;
    }

    fprintf(stderr, "LoadLibrary returned 0x%lx\n", lr);
    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD rc = 0;
    GetExitCodeProcess(pi.hProcess, &rc);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)rc;
}
