#!/bin/sh
set -eu

APK="$GITHUB_WORKSPACE/android/app/build/outputs/apk/debug/app-debug.apk"
PACKAGE="com.neo.mualiy.larp.flare.debug"
ACTIVITY="$PACKAGE/com.neo.mualiy.larp.flare.MainActivity"

cleanup() {
  adb logcat -d > "$GITHUB_WORKSPACE/emulator-logcat.txt" 2>&1 || true
}
trap cleanup EXIT

if [ ! -s "$APK" ]; then
  echo "::error::Debug APK not found: $APK"
  exit 1
fi

echo "::group::Install and launch"
if ! adb install -r "$APK" > "$GITHUB_WORKSPACE/emulator-install.log" 2>&1; then
  cat "$GITHUB_WORKSPACE/emulator-install.log"
  echo "::error::adb install failed"
  exit 1
fi
cat "$GITHUB_WORKSPACE/emulator-install.log"

adb logcat -c
adb shell input keyevent 82 >/dev/null 2>&1 || true
adb shell am start -W -n "$ACTIVITY"
sleep 20

PID=$(adb shell pidof "$PACKAGE" | tr -d '\r' || true)
echo "app_pid=$PID"
if [ -z "$PID" ]; then
  adb shell ps -A | grep -E 'flare|CloudX' || true
  echo "::error::App process not found after launch"
  exit 1
fi

adb shell dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity' | head -20 || true
adb shell dumpsys package "$PACKAGE" | grep -E 'versionName|versionCode' | head -10 || true
adb shell uiautomator dump /sdcard/window.xml >/dev/null 2>&1 || true
adb pull /sdcard/window.xml "$GITHUB_WORKSPACE/emulator-ui.xml" >/dev/null 2>&1 || true
echo "::endgroup::"

adb logcat -d > "$GITHUB_WORKSPACE/emulator-logcat.txt"
if grep -E 'FATAL EXCEPTION|ANR in com\.neo\.mualiy\.larp\.flare\.debug|Fatal signal' "$GITHUB_WORKSPACE/emulator-logcat.txt"; then
  echo "::error::Fatal emulator log entry detected"
  exit 1
fi

adb exec-out screencap -p > "$GITHUB_WORKSPACE/emulator-smoke.png"
test -s "$GITHUB_WORKSPACE/emulator-smoke.png"
