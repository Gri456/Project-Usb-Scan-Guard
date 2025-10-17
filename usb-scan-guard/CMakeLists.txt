cmake_minimum_required(VERSION 3.20)
project(UsbScanGuard LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# App Win32 (sem janela de consola)
add_executable(usb-scan-guard WIN32 src/usb_guard_win.cpp)

# Bibliotecas do Windows necessárias
target_link_libraries(usb-scan-guard PRIVATE
  setupapi       # SetupDi*
  cfgmgr32       # CM_Request_Device_Eject*
  user32         # MessageBox etc
  shell32        # Shell_NotifyIcon, ShellExecute
  shlwapi        # utilidades
  advapi32       # RegCreateKeyEx, RegSetValueEx (HKLM/HKCU)
)

# Unicode
target_compile_definitions(usb-scan-guard PRIVATE UNICODE _UNICODE)
