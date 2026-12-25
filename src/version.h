#pragma once
// The app's name and version. Everything that shows either takes it from here (build.cmd reads the exe's name too).
// APP_REPO is where its releases are, on GitHub: the app looks for a newer version there. Empty, it never does.
#define APP_NAME "Linkglass"
#define APP_EXE "linkglass"
#define APP_VERSION "0.3.0"
#define APP_VERSION_MAJOR 0
#define APP_VERSION_MINOR 3
#define APP_VERSION_PATCH 0
#define APP_REPO "FutureConfig/linkglass"

#define APP_WIDE2(s) L##s
#define APP_WIDE(s) APP_WIDE2(s)
