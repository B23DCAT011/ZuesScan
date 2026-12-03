#!/bin/sh
# Stop ZuesScan: what the "Stop ZuesScan" icon runs on Linux and macOS.
#
# docker compose stop: the containers stop, every volume (scan data, Redis's queue,
# secrets) stays. The ZuesScan icon starts it again with everything as it was. Docker
# keeps running. Same environment as zues-scan.sh (ZUES_UNATTENDED, ZUES_PROJECT).

ZUES_LIB=1 . "$(dirname -- "$0")/zues-scan.sh"
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd) || exit 1

# Say how it went: in a window where there is one, in the terminal otherwise.
result() {
    echo "$1"
    case $(dialogs) in
        osascript)
            osascript -e 'on run argv' -e 'display dialog (item 1 of argv) buttons {"OK"} default button 1 with title "ZuesScan"' \
                -e 'end run' "$1" >/dev/null 2>&1
            ;;
        zenity) zenity --info --title=ZuesScan --text="$(markup "$1")" 2>/dev/null ;;
        kdialog) kdialog --title ZuesScan --msgbox "$1" 2>/dev/null ;;
        *) pause ;;
    esac
}

if [ -t 1 ]; then printf '\033]0;ZuesScan - stopping\007'; fi  # the terminal's title
if ! find_docker; then
    result 'Docker is not installed or not on PATH: nothing to stop.'
    exit 1
fi
if ! docker info >/dev/null 2>&1; then
    result 'Docker is not running, so ZuesScan is not running either.'
    exit 0
fi
echo 'Stopping ZuesScan (data is kept)...'
if ! compose stop; then
    result 'docker compose stop failed: see the messages above.'
    exit 1
fi
result 'ZuesScan is stopped. Its data is kept; start it again with the ZuesScan icon.'
