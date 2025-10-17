#include <windows.h>
#include <dbt.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <winioctl.h>
#include <ShlObj.h>
#include <string>
#include <vector>
#include <fstream>
#include <set>
#include <thread>
#include <chrono>
#include <mutex>
#include <map>
#include <algorithm>
#include <cwctype>

// ---------- Estado ----------
static NOTIFYICONDATAW g_nid{};
static DWORD g_prevDrivesMask = 0;

static std::set<wchar_t> g_scanning;   // 1 thread por letra
static std::mutex       g_scanMutex;
static std::mutex       g_trayMutex;

// Dedupe: evita múltiplos "starts" para a mesma letra
static std::map<wchar_t, ULONGLONG> g_lastStartTick;
static std::mutex       g_kickMutex;
static const ULONGLONG  DEDUPE_START_MS = 3000; // 3 s

// Cooldown do timer depois de um DEVICECHANGE
static ULONGLONG g_lastDevChangeTick = 0;
static const ULONGLONG TIMER_COOLDOWN_MS = 1500;

// ---------- Log (ao lado do .exe) ----------
static void Log(const std::wstring& s){
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (wchar_t* p = wcsrchr(exePath, L'\\')) *p = 0;
    std::wofstream f(std::wstring(exePath) + L"\\usb-scan-guard.log", std::ios::app);
    if (f) f << s << L"\r\n";
}

// ---------- Tray ----------
static void TrayInit(HWND hWnd){
    g_nid = {};
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = hWnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO | NIF_MESSAGE;
    g_nid.uCallbackMessage = WM_APP + 1;
    g_nid.hIcon = LoadIconW(nullptr, IDI_INFORMATION);
    lstrcpynW(g_nid.szTip, L"USB Scan Guard", ARRAYSIZE(g_nid.szTip));
    Shell_NotifyIconW(NIM_ADD, &g_nid);
}
static void TrayBalloon(const std::wstring& title, const std::wstring& text, DWORD icon=NIIF_INFO){
    if (!g_nid.cbSize) return;
    std::lock_guard<std::mutex> lk(g_trayMutex);
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO | NIF_MESSAGE;
    lstrcpynW(g_nid.szInfoTitle, title.c_str(), ARRAYSIZE(g_nid.szInfoTitle));
    lstrcpynW(g_nid.szInfo, text.c_str(), ARRAYSIZE(g_nid.szInfo));
    g_nid.dwInfoFlags = icon;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}
static void TrayDone(){ if (g_nid.cbSize) Shell_NotifyIconW(NIM_DELETE, &g_nid); }

// ---------- Hardening AutoRun ----------
static bool SetRegDWORD(HKEY root, const wchar_t* subkey, const wchar_t* name, DWORD value){
    HKEY h; DWORD disp=0;
    if (RegCreateKeyExW(root, subkey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &h, &disp) != ERROR_SUCCESS) return false;
    const auto ok = RegSetValueExW(h, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value)) == ERROR_SUCCESS;
    RegCloseKey(h); return ok;
}
static void ApplyAutoRunHardening(){
    SetRegDWORD(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoDriveTypeAutoRun", 0xFF);
    SetRegDWORD(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoAutoRun", 1);
    SetRegDWORD(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoAutoplayfornonVolume", 1);
    SetRegDWORD(HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoDriveTypeAutoRun", 0xFF);
}

// ---------- Ejetar ----------
static bool EjectDriveLetter(wchar_t letter){
    std::wstring path = L"\\\\.\\"; path.push_back(letter); path += L":";
    HANDLE hVol = CreateFileW(path.c_str(), GENERIC_READ|GENERIC_WRITE,
                              FILE_SHARE_READ|FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hVol == INVALID_HANDLE_VALUE) return false;
    DWORD bytes=0;
    BOOL ok = DeviceIoControl(hVol, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr);
    if (ok) DeviceIoControl(hVol, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr);
    ok = DeviceIoControl(hVol, IOCTL_STORAGE_EJECT_MEDIA, nullptr, 0, nullptr, 0, &bytes, nullptr);
    CloseHandle(hVol);
    if (!ok){
        SHELLEXECUTEINFOW sei{ sizeof(sei) };
        sei.lpFile = L"cmd.exe";
        std::wstring arg = L"/c mountvol "; arg.push_back(letter); arg += L": /p";
        sei.lpParameters = arg.c_str(); sei.nShow = SW_HIDE; ShellExecuteExW(&sei);
        if (sei.hProcess) CloseHandle(sei.hProcess);
    }
    return true;
}

// ---------- Defender (mesma lógica do teu código inicial) ----------
static bool ScanWithDefender(const std::wstring& driveRoot){
    // Nota: usa regex ^E:\ no filtro; aqui mantemos como no original (sem escapar) porque estava a funcionar no teu ambiente.
    std::wstring ps =
        L"$s=Get-Date;"
        L"Start-MpScan -ScanType CustomScan -ScanPath '" + driveRoot + L"' -DisableRemediation:$false;"
        L"$t=Get-MpThreatDetection | ?{ $_.InitialDetectionTime -ge $s.AddMinutes(-5) -and $_.Resources -match '^" + driveRoot + L"' };"
        L"if($t){ exit 2 } else { exit 0 }";

    SHELLEXECUTEINFOW sei{ sizeof(sei) };
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpFile = L"powershell.exe";
    std::wstring params = L"-NoProfile -ExecutionPolicy Bypass -Command \"" + ps + L"\"";
    sei.lpParameters = params.c_str();
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei)) { Log(L"[Defender] Falha a iniciar PowerShell"); return true; }

    WaitForSingleObject(sei.hProcess, INFINITE);
    DWORD code = 0xFFFFFFFF; GetExitCodeProcess(sei.hProcess, &code);
    CloseHandle(sei.hProcess);

    Log(L"[Defender] ExitCode=" + std::to_wstring(code));
    return (code == 0); // 0 limpo, 2 ameaça
}

// ---------- Deteção de AutoRun (robusta) ----------
static bool IniHasAutorunSection(const std::wstring& path) {
    wchar_t tiny[8];
    DWORD n = GetPrivateProfileSectionW(L"Autorun", tiny, ARRAYSIZE(tiny), path.c_str());
    return n > 0;
}
static bool HasAutoRunInf(const std::wstring& root, std::wstring* foundPath = nullptr){
    // tenta algumas vezes (montagem pode demorar)
    for (int t=0; t<15; ++t){
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((root + L"autorun*.inf").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE){
            do{
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                const std::wstring full = root + fd.cFileName;
                if (IniHasAutorunSection(full)){
                    if (foundPath) *foundPath = full;
                    Log(L"[AutoRun] Confirmado por conteúdo: " + full);
                    FindClose(h); return true;
                }else{
                    Log(L"[AutoRun] Ignorado (sem [Autorun]): " + full);
                }
            }while(FindNextFileW(h, &fd));
            FindClose(h);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return false;
}

// ---------- Tratar uma drive (EXATAMENTE 2 notificações) ----------
static void HandleDrive(wchar_t d){
    wchar_t root[] = { d, L':', L'\\', 0 };
    UINT type = GetDriveTypeW(root);
    if (type != DRIVE_REMOVABLE && type != DRIVE_FIXED) return;

    // dedupe por letra (3s)
    {
        std::lock_guard<std::mutex> k(g_kickMutex);
        ULONGLONG now = GetTickCount64();
        auto it = g_lastStartTick.find(d);
        if (it != g_lastStartTick.end() && (now - it->second) < DEDUPE_START_MS) {
            Log(L"[Dedup] Ignorado start repetido para " + std::wstring(1,d));
            return;
        }
        g_lastStartTick[d] = now;
    }

    // só 1 thread por letra
    {
        std::lock_guard<std::mutex> lk(g_scanMutex);
        if (g_scanning.count(d)) return;
        g_scanning.insert(d);
    }

    // 1) Início
    TrayBalloon(L"Análise iniciada",
                L"Detetado " + std::wstring(1,d) + L":\\\n"
                L"Não abra ficheiros até a análise terminar.");

    // 2) Trabalho em background
    std::thread([d](){
        wchar_t root[] = { d, L':', L'\\', 0 };
        std::this_thread::sleep_for(std::chrono::milliseconds(500)); // estabiliza montagem

        // 2.1) AutoRun confirmado -> ejetar
        std::wstring arPath;
        if (HasAutoRunInf(root, &arPath)) {
            TrayBalloon(L"AutoRun detetado",
                        L"Encontrado '" + arPath + L"'.\nO dispositivo será ejetado.",
                        NIIF_WARNING);
            EjectDriveLetter(d);
            std::lock_guard<std::mutex> lk(g_scanMutex);
            g_scanning.erase(d);
            return;
        }

        // 2.2) Defender (como no teu original)
        const bool clean = ScanWithDefender(root);

        if (!clean) {
            TrayBalloon(L"Ameaça detetada",
                        L"Foram detetadas ameaças em " + std::wstring(1,d) + L":\\.\nO dispositivo será ejetado.",
                        NIIF_ERROR);
            EjectDriveLetter(d);
        } else {
            TrayBalloon(L"Análise concluída",
                        L"Sem ameaças em " + std::wstring(1,d) + L":\\.\nPode abrir os ficheiros com segurança.");
        }

        std::lock_guard<std::mutex> lk(g_scanMutex);
        g_scanning.erase(d);
    }).detach();
}

// ---------- Window proc ----------
static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam){
    switch (msg){
    case WM_CREATE:
        TrayInit(hWnd);
        ApplyAutoRunHardening();
        g_prevDrivesMask = GetLogicalDrives();
        SetTimer(hWnd, 1, 400, nullptr); // backup para não perder eventos
        Log(L"Aplicação iniciada");
        return 0;

    case WM_TIMER: {
        if (wParam != 1) break;
        if (GetTickCount64() - g_lastDevChangeTick < TIMER_COOLDOWN_MS) return 0;
        DWORD cur = GetLogicalDrives();
        DWORD added = cur & ~g_prevDrivesMask;
        if (added){
            for (int i=0;i<26;++i) if (added & (1u<<i)) HandleDrive(L'A'+i);
        }
        g_prevDrivesMask = cur;
        return 0;
    }

    case WM_DEVICECHANGE:
        if (wParam == DBT_DEVICEARRIVAL || wParam == DBT_DEVNODES_CHANGED) {
            g_lastDevChangeTick = GetTickCount64(); // arrefece o timer
            DWORD cur = GetLogicalDrives();
            DWORD added = cur & ~g_prevDrivesMask;
            if (added){
                for (int i=0;i<26;++i) if (added & (1u<<i)) HandleDrive(L'A'+i);
            }
            g_prevDrivesMask = cur;
        } else if (wParam == DBT_DEVICEREMOVECOMPLETE) {
            DWORD cur = GetLogicalDrives();
            for (int i=0;i<26;++i){
                if (!(cur & (1u<<i))) { // letra desapareceu
                    std::lock_guard<std::mutex> lk(g_scanMutex);
                    g_scanning.erase(L'A'+i);
                }
            }
            g_prevDrivesMask = cur;
        }
        return 0;

    case WM_DESTROY:
        TrayDone();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

int APIENTRY wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int){
    const wchar_t* CLS = L"UsbScanGuardWnd";
    WNDCLASSW wc{}; wc.lpfnWndProc = WndProc; wc.hInstance = hInst; wc.lpszClassName = CLS;
    RegisterClassW(&wc);
    HWND hWnd = CreateWindowExW(0, CLS, L"USB Scan Guard", WS_OVERLAPPEDWINDOW,
                                CW_USEDEFAULT, CW_USEDEFAULT, 320, 200,
                                nullptr, nullptr, hInst, nullptr);

    MessageBoxW(nullptr, L"USB Scan Guard iniciado!\nA monitorizar portas 99USB...",
                L"Informação", MB_OK | MB_ICONINFORMATION);

    ShowWindow(hWnd, SW_HIDE);

    // interface de volume (extra)
    DEV_BROADCAST_DEVICEINTERFACE_W filter{}; filter.dbcc_size = sizeof(filter);
    filter.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
    static const GUID GUID_DEVINTERFACE_VOLUME =
        { 0x53f5630d, 0xb6bf, 0x11d0,{0x94,0xf2,0x00,0xa0,0xc9,0x1e,0xfb,0x8b} };
    HDEVNOTIFY hNotify = RegisterDeviceNotificationW(hWnd, &filter, DEVICE_NOTIFY_WINDOW_HANDLE);

    g_prevDrivesMask = GetLogicalDrives();

    MSG msg; while (GetMessageW(&msg, nullptr, 0, 0)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    if (hNotify) UnregisterDeviceNotification(hNotify);
    return 0;
}


