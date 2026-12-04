#!/bin/sh
set -eu

APK="$GITHUB_WORKSPACE/android/app/build/outputs/apk/debug/app-debug.apk"
PACKAGE="com.neo.mualiy.larp.flare.debug"
ACTIVITY="$PACKAGE/com.neo.mualiy.larp.flare.MainActivity"
UI="python3 $GITHUB_WORKSPACE/.github/scripts/android-emulator-ui.py"
WARP_EVIDENCE="$GITHUB_WORKSPACE/emulator-warp.txt"

cleanup() {
  adb logcat -d > "$GITHUB_WORKSPACE/emulator-logcat.txt" 2>&1 || true
  adb shell run-as "$PACKAGE" cat files/diagnostics/flare-vpn.log > "$GITHUB_WORKSPACE/emulator-flare-diagnostics.txt" 2>&1 || true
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

SDK=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
if [ "$SDK" -ge 33 ]; then
  adb shell pm grant "$PACKAGE" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
fi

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
$UI dump "$GITHUB_WORKSPACE/emulator-ui.xml"
echo "::endgroup::"

if [ "${WARP_E2E:-false}" = "true" ]; then
  echo "::group::WARP registration and internet smoke"
  : > "$WARP_EVIDENCE"

  $UI tap "WARP"
  sleep 2
  $UI tap "Yeni WARP profili oluştur"

  registered=false
  attempt=0
  while [ "$attempt" -lt 40 ]; do
    sleep 2
    if $UI has-text --contains "WARP-"; then
      registered=true
      break
    fi
    if $UI has-text --contains "WARP kaydı başarısız"; then
      $UI dump "$GITHUB_WORKSPACE/emulator-warp-ui.xml"
      echo "::error::Cloudflare WARP registration failed"
      exit 1
    fi
    attempt=$((attempt + 1))
  done
  if [ "$registered" != "true" ]; then
    $UI dump "$GITHUB_WORKSPACE/emulator-warp-ui.xml"
    echo "::error::Timed out waiting for WARP profile"
    exit 1
  fi
  echo "WARP profile registered" | tee -a "$WARP_EVIDENCE"

  $UI tap "Bağlantı"
  sleep 2
  $UI tap "VPN'yi başlat"

  consent=false
  attempt=0
  while [ "$attempt" -lt 20 ]; do
    sleep 1
    if $UI tap "OK" "Tamam" "İzin ver" "Allow"; then
      consent=true
      break
    fi
    attempt=$((attempt + 1))
  done
  if [ "$consent" != "true" ]; then
    $UI dump "$GITHUB_WORKSPACE/emulator-warp-ui.xml"
    echo "::error::VPN consent dialog not found"
    exit 1
  fi

  connected=false
  attempt=0
  while [ "$attempt" -lt 120 ]; do
    sleep 2
    if $UI has-text "Korumasın"; then
      connected=true
      break
    fi
    if $UI has-text "Bağlantı hatası"; then
      $UI dump "$GITHUB_WORKSPACE/emulator-warp-ui.xml"
      echo "::error::VPN reported a connection error"
      exit 1
    fi
    attempt=$((attempt + 1))
  done
  if [ "$connected" != "true" ]; then
    $UI dump "$GITHUB_WORKSPACE/emulator-warp-ui.xml"
    echo "::error::Timed out waiting for VPN connected state"
    exit 1
  fi
  echo "VPN reported verified connected state" | tee -a "$WARP_EVIDENCE"
  if ! $UI has-text --contains "Doğrulandı"; then
    $UI dump "$GITHUB_WORKSPACE/emulator-warp-ui.xml"
    echo "::error::Connected UI is missing verification evidence"
    exit 1
  fi
  # UIAutomator ekran görüntüsündeki metinler yalnızca ekranda görünenleri
  # içerir. Çıkış IP'si bazen ilk doğrulamadan sonra görünürlükten çıkar;
  # kanıtı sağlam tutmak için uygulamanın kendi günlüğünden de doğrula.
  FLARE_LOG="$GITHUB_WORKSPACE/emulator-flare-vpn.log"
  adb shell run-as "$PACKAGE" cat files/diagnostics/flare-vpn.log > "$FLARE_LOG" 2>&1 || true
  for evidence in '[verify-success]' 'http=204' 'udp=' 'exit='; do
    if ! grep -Fq "$evidence" "$FLARE_LOG"; then
      echo "::error::Missing VPN verification log evidence: $evidence"
      exit 1
    fi
    echo "verification log evidence: $evidence" | tee -a "$WARP_EVIDENCE"
  done

  adb shell input swipe 500 1500 500 500 300 >/dev/null 2>&1 || true
  sleep 1
  $UI dump "$GITHUB_WORKSPACE/emulator-warp-ui.xml"
  $UI has-text --contains "HTTPS/204: HTTP 204"
  $UI has-text --contains "UDP/STUN:"

  printf '\n=== ip route ===\n' >> "$WARP_EVIDENCE"
  adb shell ip route >> "$WARP_EVIDENCE" 2>&1 || true
  printf '\n=== ip -6 route ===\n' >> "$WARP_EVIDENCE"
  adb shell ip -6 route >> "$WARP_EVIDENCE" 2>&1 || true

  internet=false
  attempt=0
  while [ "$attempt" -lt 10 ]; do
    printf '\n=== ping 1.1.1.1 attempt %s ===\n' "$attempt" >> "$WARP_EVIDENCE"
    if adb shell ping -c 2 -w 8 1.1.1.1 >> "$WARP_EVIDENCE" 2>&1; then
      internet=true
      break
    fi
    sleep 3
    attempt=$((attempt + 1))
  done
  if [ "$internet" != "true" ]; then
    $UI dump "$GITHUB_WORKSPACE/emulator-warp-ui.xml"
    echo "::error::No internet response through the active VPN"
    exit 1
  fi

  printf '\n=== ping 8.8.8.8 ===\n' >> "$WARP_EVIDENCE"
  if ! adb shell ping -c 2 -w 8 8.8.8.8 >> "$WARP_EVIDENCE" 2>&1; then
    echo "::error::Secondary internet probe failed"
    exit 1
  fi
  printf '\n=== ping www.cloudflare.com ===\n' >> "$WARP_EVIDENCE"
  if ! adb shell ping -c 2 -w 10 www.cloudflare.com >> "$WARP_EVIDENCE" 2>&1; then
    echo "::error::DNS/internet probe failed"
    exit 1
  fi

  # 1200 bayt yük 1280 TUN sınırının altında kalır ve parçalanma gerektirmez.
  printf '\n=== unfragmented large ping through TUN (1200-byte payload) ===\n' >> "$WARP_EVIDENCE"
  if ! adb shell ping -c 2 -w 10 -s 1200 1.1.1.1 >> "$WARP_EVIDENCE" 2>&1; then
    echo "::error::Unfragmented large-packet TUN probe failed"
    exit 1
  fi

  # Speedtest tipi aktarımı TCP segmentlerine dayanır. Android shell içinde
  # çalışan küçük Java probe'u HTTPS üzerinden en az 64 KB indirerek büyük
  # TCP aktarımını TUN üzerinden doğrular. nc/80 kontrolü bazı ağlarda
  # güvenilir olduğundan emülatör smoke testinde kullanılmaz.
  PROBE_DIR="${RUNNER_TEMP:-/tmp}/cloudx-tun-probe"
  PROBE_JAR="$PROBE_DIR/cloudx-tun-probe.jar"
  D8=$(find "$ANDROID_HOME/build-tools" -type f -name d8 | sort -V | tail -1)
  if [ -z "$D8" ] || [ ! -x "$D8" ]; then
    echo "::error::Android d8 was not found"
    exit 1
  fi
  rm -rf "$PROBE_DIR"
  mkdir -p "$PROBE_DIR"
  PROBE_BUILD_LOG="$GITHUB_WORKSPACE/emulator-tun-probe-build.log"
  if ! javac --release 8 -d "$PROBE_DIR" "$GITHUB_WORKSPACE/.github/scripts/CloudXTunProbe.java" > "$PROBE_BUILD_LOG" 2>&1; then
    cat "$PROBE_BUILD_LOG"
    echo "::error::Could not compile the TUN HTTPS probe"
    exit 1
  fi
  if ! "$D8" --min-api 24 --output "$PROBE_JAR" "$PROBE_DIR/CloudXTunProbe.class" >> "$PROBE_BUILD_LOG" 2>&1; then
    cat "$PROBE_BUILD_LOG"
    echo "::error::Could not dex the TUN HTTPS probe"
    exit 1
  fi
  HTTP_EVIDENCE="$GITHUB_WORKSPACE/emulator-tun-http.txt"
  printf '\n=== large HTTPS response through TUN ===\n' >> "$WARP_EVIDENCE"
  if ! adb push "$PROBE_JAR" /data/local/tmp/cloudx-tun-probe.jar > "$HTTP_EVIDENCE" 2>&1; then
    cat "$HTTP_EVIDENCE" >> "$WARP_EVIDENCE"
    echo "::error::Could not install the TUN HTTPS probe"
    exit 1
  fi
  if ! adb shell dalvikvm -cp /data/local/tmp/cloudx-tun-probe.jar CloudXTunProbe \
      https://github.com/MuhammedAliMizrakTR/CloudX-WarpNEO 65536 >> "$HTTP_EVIDENCE" 2>&1; then
    cat "$HTTP_EVIDENCE" >> "$WARP_EVIDENCE"
    echo "::error::Large HTTPS transfer through TUN failed"
    exit 1
  fi
  cat "$HTTP_EVIDENCE" >> "$WARP_EVIDENCE"
  grep -q 'TUN_HTTPS_OK status=2.. bytes=65536' "$HTTP_EVIDENCE"

  echo "WARP VPN internet probes passed" | tee -a "$WARP_EVIDENCE"
  $UI dump "$GITHUB_WORKSPACE/emulator-warp-ui.xml"
  echo "::endgroup::"
fi

adb logcat -d > "$GITHUB_WORKSPACE/emulator-logcat.txt"
if grep -E 'FATAL EXCEPTION|ANR in com\.neo\.mualiy\.larp\.flare\.debug|Fatal signal' "$GITHUB_WORKSPACE/emulator-logcat.txt"; then
  echo "::error::Fatal emulator log entry detected"
  exit 1
fi

adb exec-out screencap -p > "$GITHUB_WORKSPACE/emulator-smoke.png"
test -s "$GITHUB_WORKSPACE/emulator-smoke.png"
