#pragma once
// The app's name and version. Everything that shows either takes it from here (build.cmd reads the exe's name too).
#define APP_NAME "Linkglass"
#define APP_EXE "linkglass"
#define APP_VERSION "0.1.0"
#define APP_VERSION_MAJOR 0
#define APP_VERSION_MINOR 1
#define APP_VERSION_PATCH 0

#define APP_WIDE2(s) L##s
#define APP_WIDE(s) APP_WIDE2(s)
