@echo off
rem Builds one portable exe in build\, named after the app: static CRT, nothing to install.
rem Needs the MSVC C++ build tools (VS 2022 or later, or Build Tools) and a Windows SDK.
rem   build.cmd          the app
rem   build.cmd dev      the app as <name>-dev.exe (leaves a running one alone)
rem   build.cmd test     the tests, and runs them
rem   build.cmd release  the app and the tests, then build\<name>-<version>-win-x64.zip (exe, README, LICENCE)
rem A full build also writes build\<name>.exe.sha256: a release carries it beside the exe, for updates.
setlocal
cd /d "%~dp0"

if defined VSCMD_VER goto :build
set "VCVARS="
set "VSINST=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer"
if not exist "%VSINST%\vswhere.exe" goto :novswhere
pushd "%VSINST%"
for /f "usebackq delims=" %%i in (`.\vswhere.exe -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2^>nul`) do set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
popd
:novswhere
if not defined VCVARS set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" goto :notools
call "%VCVARS%" >nul 2>&1 || exit /b 1
goto :build

:notools
echo Could not find vcvars64.bat - install the MSVC C++ build tools.
exit /b 1

:build
rem The name and version are the ones in src\version.h, so the exe, its details and the About page agree.
for /f "tokens=3" %%v in ('findstr /b /c:"#define APP_EXE " src\version.h') do set EXE=%%~v
for /f "tokens=3" %%v in ('findstr /b /c:"#define APP_VERSION " src\version.h') do set VER=%%~v
if not defined EXE (echo Could not read the name from src\version.h & exit /b 1)

if not exist build\obj mkdir build\obj
if not exist build\gen mkdir build\gen
set CFLAGS=/nologo /std:c++20 /utf-8 /EHsc /O2 /MT /W4 /wd4100 /wd4127 /wd4324 /MP /DUNICODE /D_UNICODE /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS /Ishared /Isrc /Ibuild\gen
set SHARED=shared\util.cpp shared\http.cpp shared\update.cpp
set CORE=src\read.cpp src\demo.cpp src\live.cpp src\mask.cpp src\rules.cpp src\health.cpp src\past.cpp src\record.cpp src\change.cpp src\policies.cpp src\settings.cpp src\items.cpp src\demo_items.cpp src\demo_policies.cpp src\demo_settings.cpp src\air.cpp src\blocks.cpp src\reach.cpp
set LIBS=user32.lib gdi32.lib shell32.lib shlwapi.lib ole32.lib advapi32.lib bcrypt.lib crypt32.lib winhttp.lib iphlpapi.lib ws2_32.lib version.lib
set GFXLIBS=d3d11.lib dxgi.lib d2d1.lib dwrite.lib dwmapi.lib dxguid.lib windowscodecs.lib comctl32.lib wtsapi32.lib runtimeobject.lib

if "%1"=="test" goto :test

echo == shaders
fxc /nologo /T vs_4_0 /E vsMain /O3 /Vn kPresentVs /Fh build\gen\present_vs.h shared\present.hlsl >nul || exit /b 1
fxc /nologo /T ps_4_0 /E psMain /O3 /Vn kPresentPs /Fh build\gen\present_ps.h shared\present.hlsl >nul || exit /b 1

set OUT=build\%EXE%.exe
set OBJ=build\obj\app
if "%1"=="dev" set OUT=build\%EXE%-dev.exe
if "%1"=="dev" set OBJ=build\obj\dev
if not exist %OBJ% mkdir %OBJ%
rem 0x800: Windows' own DLLs come from its system folder only, not from the one the exe is in.
echo == app
rc /nologo /fo %OBJ%\app.res src\app.rc || exit /b 1
cl %CFLAGS% /Fo%OBJ%\ /Fd%OBJ%\ %SHARED% shared\draw.cpp shared\ui.cpp %CORE% src\main.cpp src\pages\*.cpp %OBJ%\app.res /Fe:%OUT% ^
  /link /SUBSYSTEM:WINDOWS /MANIFEST:NO /DEPENDENTLOADFLAG:0x800 %LIBS% %GFXLIBS% || exit /b 1
rem The checksum an update checks the download against.
if not "%1"=="dev" powershell -NoProfile -Command "$ErrorActionPreference = 'Stop'; $h = (Get-FileHash -Algorithm SHA256 -LiteralPath '%OUT%').Hash.ToLower(); [IO.File]::WriteAllText('%OUT%.sha256', $h + '  %EXE%.exe' + [char]10)" || exit /b 1
echo == done: %OUT%
if not "%1"=="release" exit /b 0

call "%~f0" test || exit /b 1
set ZIP=build\%EXE%-%VER%-win-x64.zip
if exist build\release rmdir /s /q build\release
mkdir build\release
copy /y %OUT% build\release\%EXE%.exe >nul || exit /b 1
copy /y README.md build\release\README.md >nul || exit /b 1
copy /y LICENSE build\release\LICENSE.txt >nul || exit /b 1
if exist %ZIP% del %ZIP%
powershell -NoProfile -Command "Compress-Archive -Path 'build\release\*' -DestinationPath '%ZIP%'" || exit /b 1
echo == release: %ZIP%
exit /b 0

:test
if not exist build\obj\test mkdir build\obj\test
echo == tests
cl %CFLAGS% /Fobuild\obj\test\ /Fdbuild\obj\test\ tests\tests.cpp %SHARED% %CORE% /Fe:build\tests.exe /link /SUBSYSTEM:CONSOLE %LIBS% || exit /b 1
build\tests.exe %2 %3 %4 || exit /b 1
exit /b 0
