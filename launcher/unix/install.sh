#!/bin/sh
# Put ZuesScan icons where the desktop shows them (or take them away). No root rights:
# the icons are the current user's. Run it again after moving the folder.
#
#   sh launcher/unix/install.sh               install
#   sh launcher/unix/install.sh --uninstall   remove the icons (ZuesScan's data is kept)
#
# Linux (freedesktop: GNOME, KDE, Xfce, ...):
#   ~/.local/share/applications/zues-scan.desktop       ZuesScan (right click: Stop ZuesScan)
#   ~/.local/share/applications/zues-scan-stop.desktop  Stop ZuesScan
#   ~/Desktop/zues-scan.desktop                         ZuesScan, if there is a Desktop folder
# macOS:
#   ~/Applications/ZuesScan.app, ~/Applications/Stop ZuesScan.app (Launchpad, Spotlight);
#   each opens Terminal on the script, so that the first start's progress can be seen.
#
# Environment (tests): ZUES_APPLICATIONS, ZUES_DESKTOP (empty: no Desktop icon), ZUES_OS.

set -e
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$HERE/../.." && pwd)
OS=${ZUES_OS:-$(uname -s)}
START=$HERE/zues-scan.sh
STOP=$HERE/stop-zues-scan.sh

die() {
    printf 'install.sh: %s\n' "$1" >&2
    exit 1
}

[ -f "$ROOT/compose.yaml" ] ||
    die "compose.yaml not found in $ROOT: run this script from launcher/unix of a ZuesScan checkout"
# A .desktop Exec line and an AppleScript string each have their own quoting; a folder
# name with one of these characters would need both. Refused instead of half-quoted.
# shellcheck disable=SC1003 # a backslash inside single quotes, on purpose
case $ROOT in
    *'"'* | *'`'* | *'$'* | *'\'* | *'%'* | *"'"* | *'
'*)
        die "the folder's path has a quote, \`, \$, \\, % or a line break: move ZuesScan to a plainer path ($ROOT)"
        ;;
esac

desktop_dir() {
    if [ "${ZUES_DESKTOP+set}" = set ]; then
        printf '%s' "$ZUES_DESKTOP"
    elif command -v xdg-user-dir >/dev/null 2>&1; then
        xdg-user-dir DESKTOP
    else
        printf '%s' "$HOME/Desktop"
    fi
}

# --- Linux ---------------------------------------------------------------------------

desktop_entry() { # name, comment, script, with the Stop action (yes/no)
    cat <<EOF
[Desktop Entry]
Type=Application
Version=1.5
Name=$1
GenericName=Attack surface scanner
Comment=$2
Exec=sh "$3"
Path=$ROOT
Icon=$ROOT/launcher/logo.svg
Terminal=true
Categories=System;Security;
Keywords=scan;nmap;nuclei;vulnerability;recon;
StartupNotify=false
EOF
    if [ "$4" = yes ]; then
        cat <<EOF
Actions=stop;

[Desktop Action stop]
Name=Stop ZuesScan
Exec=sh "$STOP"
EOF
    fi
}

linux_install() {
    apps=${ZUES_APPLICATIONS:-${XDG_DATA_HOME:-$HOME/.local/share}/applications}
    mkdir -p "$apps"
    desktop_entry ZuesScan 'Start ZuesScan and open its dashboard' "$START" yes >"$apps/zues-scan.desktop"
    desktop_entry 'Stop ZuesScan' 'Stop ZuesScan (its data is kept)' "$STOP" no >"$apps/zues-scan-stop.desktop"
    echo "created  $apps/zues-scan.desktop"
    echo "created  $apps/zues-scan-stop.desktop"
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$apps" 2>/dev/null || true
    fi

    desk=$(desktop_dir)
    if [ -n "$desk" ] && [ -d "$desk" ]; then
        cp "$apps/zues-scan.desktop" "$desk/zues-scan.desktop"
        # GNOME runs a Desktop launcher only when it is executable and marked trusted.
        chmod +x "$desk/zues-scan.desktop"
        if command -v gio >/dev/null 2>&1; then
            gio set "$desk/zues-scan.desktop" metadata::trusted true 2>/dev/null || true
        fi
        echo "created  $desk/zues-scan.desktop"
    fi
}

linux_uninstall() {
    apps=${ZUES_APPLICATIONS:-${XDG_DATA_HOME:-$HOME/.local/share}/applications}
    desk=$(desktop_dir)
    for f in "$apps/zues-scan.desktop" "$apps/zues-scan-stop.desktop" "${desk:+$desk/zues-scan.desktop}"; do
        if [ -n "$f" ] && [ -f "$f" ]; then
            rm -f "$f"
            echo "removed  $f"
        fi
    done
}

# --- macOS ---------------------------------------------------------------------------

app_bundle() { # app path, name, bundle id, script
    rm -rf "$1"
    mkdir -p "$1/Contents/MacOS" "$1/Contents/Resources"
    cp "$ROOT/launcher/macos/zues.icns" "$1/Contents/Resources/zues.icns"
    cat >"$1/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>launch</string>
	<key>CFBundleIconFile</key>
	<string>zues</string>
	<key>CFBundleIdentifier</key>
	<string>$3</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>$2</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>10.13</string>
	<key>NSAppleEventsUsageDescription</key>
	<string>ZuesScan opens Terminal to show its progress.</string>
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
EOF
    # The app itself is this script: it asks Terminal to run the launcher in a new window
    # (macOS asks once whether the app may control Terminal).
    cat >"$1/Contents/MacOS/launch" <<EOF
#!/bin/sh
exec osascript -e 'on run argv' -e 'tell application "Terminal"' -e 'activate' \\
    -e 'do script "exec sh " & quoted form of (item 1 of argv)' -e 'end tell' -e 'end run' \\
    '$4'
EOF
    chmod +x "$1/Contents/MacOS/launch"
    echo "created  $1"
}

mac_install() {
    apps=${ZUES_APPLICATIONS:-$HOME/Applications}
    mkdir -p "$apps"
    app_bundle "$apps/ZuesScan.app" ZuesScan io.github.b23dcat011.zuesscan "$START"
    app_bundle "$apps/Stop ZuesScan.app" 'Stop ZuesScan' io.github.b23dcat011.zuesscan.stop "$STOP"
    # Finder caches icons: tell it the apps changed.
    touch "$apps/ZuesScan.app" "$apps/Stop ZuesScan.app"
}

mac_uninstall() {
    apps=${ZUES_APPLICATIONS:-$HOME/Applications}
    for f in "$apps/ZuesScan.app" "$apps/Stop ZuesScan.app"; do
        if [ -d "$f" ]; then
            rm -rf "$f"
            echo "removed  $f"
        fi
    done
}

case ${1:-} in
    --uninstall) action=uninstall ;;
    '') action=install ;;
    *) die "usage: sh install.sh [--uninstall]" ;;
esac
case $OS in
    Linux) "linux_$action" ;;
    Darwin) "mac_$action" ;;
    *) die "$OS: use launcher/windows on Windows; this script is for Linux and macOS" ;;
esac
if [ "$action" = install ]; then
    echo
    echo 'Start ZuesScan from its icon. Needs Docker (Engine or Desktop) with Compose v2.'
fi
