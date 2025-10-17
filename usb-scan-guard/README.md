# USB Scan Guard (Windows)

App Win32 que:
- desativa AutoRun/AutoPlay (aplica chaves de registo; execute pelo menos 1x como Administrador);
- quando uma pen USB é ligada, mostra aviso para não abrir ficheiros;
- executa **Microsoft Defender** (PowerShell) para escanear a letra da pen;
- se houver ameaça, avisa e tenta **ejetar** a unidade.

## Requisitos
- Windows 10/11
- MSVC (Visual Studio 2019/2022 Build Tools) + Windows SDK
- CMake 3.20+

## Compilar com VS Code (CMake Tools)
1. `Ctrl+Shift+P` → CMake: Scan for Kits → escolha **Visual Studio ... amd64**.
2. `Ctrl+Shift+P` → CMake: Configure
3. `Ctrl+Shift+P` → CMake: Build
4. Execute `usb-scan-guard.exe` (1ª vez **como Administrador**).

## Compilar pela linha de comando
Abra **x64 Native Tools Command Prompt** e rode:

```
cmake -S . -B build -G "Visual Studio 16 2019" -A x64
cmake --build build --config Release
```

ou sem CMake:

```
cl /EHsc /W4 /DUNICODE /D_UNICODE /O2 src\usb_guard_win.cpp ^
  user32.lib shell32.lib shlwapi.lib setupapi.lib cfgmgr32.lib advapi32.lib ^
  /link /SUBSYSTEM:WINDOWS /OUT:usb-scan-guard.exe
```

## Observações
- O scan usa `Start-MpScan`. Requer Microsoft Defender ativo.
- Ejeção pode falhar se a unidade estiver em uso ou sem privilégios.
