@echo off
rem Builds one portable exe in build\, named after the app: static CRT, nothing to install.
rem Needs the MSVC C++ build tools, 14.52 or later (VS 2026 or its Build Tools), and the Windows SDK, 10.0.28000 or later.
rem   build.cmd          the app
rem   build.cmd dev      the app as <name>-dev.exe (leaves a running one alone)
rem   build.cmd test     the tests, and runs them
rem   build.cmd release  the app and the tests, then build\<name>-<version>-win-x64.zip (exe, README, LICENCE)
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
if not defined VCVARS set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" goto :notools
call "%VCVARS%" >nul 2>&1 || exit /b 1
goto :build

:notools
echo Could not find vcvars64.bat - install the MSVC C++ build tools.
exit /b 1

:oldtools
echo This needs MSVC 14.52 and the Windows SDK 10.0.28000, or later. Found: %TOOLS%
exit /b 1

:build
rem An older compiler only warns that it doesn't know /std:c++23, and then fails on the code.
set "TOOLS=MSVC %VCToolsVersion%, Windows SDK %WindowsSDKVersion:\=%"
if "%VCToolsVersion%" LSS "14.52" goto :oldtools
if "%WindowsSDKVersion%" LSS "10.0.28000" goto :oldtools
echo == %TOOLS%
rem The name and version are the ones in src\version.h, so the exe, its details and the About page agree.
for /f "tokens=3" %%v in ('findstr /b /c:"#define APP_EXE " src\version.h') do set EXE=%%~v
for /f "tokens=3" %%v in ('findstr /b /c:"#define APP_VERSION " src\version.h') do set VER=%%~v
if not defined EXE (echo Could not read the name from src\version.h & exit /b 1)

if not exist build\obj mkdir build\obj
if not exist build\gen mkdir build\gen
set CFLAGS=/nologo /std:c++23 /utf-8 /EHsc /O2 /MT /W4 /wd4100 /wd4127 /wd4324 /MP /DUNICODE /D_UNICODE /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS /Ishared /Isrc /Ibuild\gen
set SHARED=shared\util.cpp shared\http.cpp
set CORE=src\read.cpp src\demo.cpp src\live.cpp src\mask.cpp src\rules.cpp src\health.cpp src\past.cpp src\record.cpp src\change.cpp src\air.cpp src\blocks.cpp
set LIBS=user32.lib gdi32.lib shell32.lib shlwapi.lib ole32.lib advapi32.lib bcrypt.lib crypt32.lib winhttp.lib iphlpapi.lib ws2_32.lib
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
echo == app
rc /nologo /fo %OBJ%\app.res src\app.rc || exit /b 1
cl %CFLAGS% /Fo%OBJ%\ /Fd%OBJ%\ %SHARED% shared\draw.cpp shared\ui.cpp %CORE% src\main.cpp src\pages\*.cpp %OBJ%\app.res /Fe:%OUT% ^
  /link /SUBSYSTEM:WINDOWS /MANIFEST:NO %LIBS% %GFXLIBS% || exit /b 1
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
