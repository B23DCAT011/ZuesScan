#!/bin/sh
# Start ZuesScan and open its dashboard: what the ZuesScan icon runs on Linux and macOS.
#
#   1. Docker: not installed -> say where to get it; installed but not running -> start
#      Docker Desktop and wait for it (Docker Engine on Linux: say how to start it).
#   2. docker compose up -d (with --build, so the image matches this checkout; a released
#      image instead when ZUES_IMAGE is set).
#   3. Wait until the dashboard answers.
#   4. First start only: make an admin token and show it once, in a window, to copy.
#   5. Open the dashboard in the browser.
#
# Data stays in Docker volumes; stop-zues-scan.sh stops the service without deleting
# anything. The same steps as launcher/windows/ZuesScan.ps1.
#
# Environment:
#   ZUES_UNATTENDED=1   no windows, no pause, no browser: messages go to the terminal and
#                       the first admin's token is printed there (scripts and tests)
#   ZUES_PROJECT        Docker Compose project name (default zues-scan, as in compose.yaml)
#   ZUES_IMAGE          a released image instead of a local build
#   ZUES_DOCKER_WAIT    seconds to wait for Docker (default 300)
#   ZUES_WEB_WAIT       seconds to wait for the dashboard (default 900)
#   ZUES_LIB=1          define the functions only, start nothing (tests: `. zues-scan.sh`)

URL=http://127.0.0.1:8000
UNATTENDED=${ZUES_UNATTENDED:-0}
PROJECT=${ZUES_PROJECT:-zues-scan}
OS=${ZUES_OS:-$(uname -s)}

# A login name as a ZuesScan token name: [a-z0-9][a-z0-9_-]{0,63}. Login names are ASCII
# in practice; any other byte becomes '-' like the other characters outside the set.
zues_name() {
    _n=$(printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]' | LC_ALL=C tr -cs 'a-z0-9_-' '-')
    _n=$(printf '%s' "$_n" | sed -e 's/^[-_]*//' -e 's/[-_]*$//' | cut -c1-64 | sed 's/[-_]*$//')
    case $_n in
        [a-z0-9]*) ;;
        *) _n='admin' ;;
    esac
    printf '%s\n' "$_n"
}

# The token line of `zues user add`: the line after "... (shown once, keep it secret):".
token_from_output() {
    awk 'found { sub(/^[ \t]+/, ""); sub(/[ \t\r]+$/, ""); print; exit } /shown once/ { found = 1 }'
}

# Whether `zues user list` (on stdin) shows an admin token (service.toml's or the dashboard's).
has_admin() {
    awk 'NR > 1 && $2 == "admin" { found = 1 } END { exit !found }'
}

# Which window toolkit can talk to the user: osascript, zenity, kdialog, or none
# (then the terminal the icon opened does).
dialogs() {
    if [ "$UNATTENDED" = 1 ]; then
        echo none
    elif [ "$OS" = Darwin ] && command -v osascript >/dev/null 2>&1; then
        echo osascript
    elif [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
        echo none
    elif command -v zenity >/dev/null 2>&1; then
        echo zenity
    elif command -v kdialog >/dev/null 2>&1; then
        echo kdialog
    else
        echo none
    fi
}

# Pango markup (zenity) reads &, < and > as markup.
markup() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

pause() {
    if [ "$UNATTENDED" != 1 ] && [ -t 0 ]; then
        printf '%s' "${1:-Press Enter to close}"
        read -r _ || true
    fi
}

open_url() {
    if [ "$OS" = Darwin ]; then
        open "$1"
    elif command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$1" >/dev/null 2>&1 &
    else
        echo "Open $1 in a browser."
    fi
}

# Say what went wrong, offer the page that fixes it (if any), and stop.
fail() {
    printf 'ERROR: %s\n' "$1" >&2
    [ -n "${2:-}" ] && printf 'See: %s\n' "$2" >&2
    case $(dialogs) in
        osascript)
            if [ -n "${2:-}" ]; then
                _b=$(osascript -e 'on run argv' \
                    -e 'display alert "ZuesScan" message (item 1 of argv) as critical buttons {"Close", "Open the download page"} default button 2' \
                    -e 'button returned of result' -e 'end run' "$1" 2>/dev/null)
                [ "$_b" = "Open the download page" ] && open "$2"
            else
                osascript -e 'on run argv' \
                    -e 'display alert "ZuesScan" message (item 1 of argv) as critical' \
                    -e 'end run' "$1" >/dev/null 2>&1
            fi
            ;;
        zenity)
            if [ -n "${2:-}" ]; then
                zenity --question --title=ZuesScan --ok-label="Open the download page" \
                    --cancel-label=Close --text="$(markup "$1")" 2>/dev/null && open_url "$2"
            else
                zenity --error --title=ZuesScan --text="$(markup "$1")" 2>/dev/null
            fi
            ;;
        kdialog)
            if [ -n "${2:-}" ]; then
                kdialog --title ZuesScan --yesno "$1

Open the download page?" 2>/dev/null && open_url "$2"
            else
                kdialog --title ZuesScan --error "$1" 2>/dev/null
            fi
            ;;
        *) pause ;;
    esac
    exit 1
}

# The docker CLI, also where installers put it when the shell's PATH does not say so.
find_docker() {
    command -v docker >/dev/null 2>&1 && return 0
    for _d in /usr/local/bin /opt/homebrew/bin "$HOME/.docker/bin" \
        /Applications/Docker.app/Contents/Resources/bin; do
        if [ -x "$_d/docker" ]; then
            PATH="$_d:$PATH"
            export PATH
            return 0
        fi
    done
    return 1
}

docker_download() {
    if [ "$OS" = Darwin ]; then
        echo https://docs.docker.com/desktop/setup/install/mac-install/
    else
        echo https://docs.docker.com/engine/install/
    fi
}

wait_docker() {
    _wait=${ZUES_DOCKER_WAIT:-300}
    _err=$(docker info 2>&1) && return 0
    case $_err in
        *"permission denied"*)
            fail "Docker is running, but this user may not use it. Add yourself to the docker group (sudo usermod -aG docker $(id -un)), log out and in again, then start ZuesScan again."
            ;;
    esac
    if [ "$OS" = Darwin ]; then
        if [ -d /Applications/Docker.app ] || [ -d "$HOME/Applications/Docker.app" ]; then
            echo 'Starting Docker Desktop...'
            open -a Docker
        else
            fail 'Docker is installed but not running, and Docker Desktop was not found. Start your Docker (Colima: colima start; OrbStack: open it), then ZuesScan again.'
        fi
    elif systemctl --user cat docker-desktop >/dev/null 2>&1; then
        echo 'Starting Docker Desktop...'
        systemctl --user start docker-desktop
    else
        fail 'The Docker service is not running. Start it in a terminal: sudo systemctl start docker (and sudo systemctl enable docker to have it start with the computer), then start ZuesScan again.'
    fi
    printf 'Waiting for Docker'
    _end=$(($(date +%s) + _wait))
    while [ "$(date +%s)" -lt "$_end" ]; do
        sleep 3
        printf '.'
        if docker info >/dev/null 2>&1; then
            echo ' ready'
            return 0
        fi
    done
    echo
    fail "Docker did not start within $_wait seconds. Open Docker Desktop, wait until it says it is running, then start ZuesScan again."
}

compose() {
    docker compose -f "$ROOT/compose.yaml" -p "$PROJECT" "$@"
}

# One look at /healthz: curl or wget on the host, else Python inside the web container.
healthy() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsS -m 3 -o /dev/null "$URL/healthz" 2>/dev/null
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 3 -O /dev/null "$URL/healthz" 2>/dev/null
    else
        compose exec -T web python -c \
            "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)" \
            >/dev/null 2>&1
    fi
}

wait_dashboard() {
    _wait=${ZUES_WEB_WAIT:-900}
    printf 'Waiting for the dashboard (%s)' "$URL"
    _end=$(($(date +%s) + _wait))
    while [ "$(date +%s)" -lt "$_end" ]; do
        if healthy; then
            echo ' ready'
            return 0
        fi
        sleep 2
        printf '.'
    done
    echo
    fail "The dashboard did not answer within $_wait seconds. See: docker compose -p $PROJECT logs web"
}

lost_token_hint() {
    printf 'Lost it? Run in %s:\n    docker compose exec web zues user rotate %s' "$ROOT" "$1"
}

# The first admin's token, once: a window with the token selected and a Copy button where
# the toolkit has one; the terminal otherwise.
show_token() {
    _text="ZuesScan made an admin token for '$1'. It is shown only this once: copy it now and keep it somewhere safe (a password manager). Paste it on the dashboard's sign-in page.

$(lost_token_hint "$1")"
    case $(dialogs) in
        osascript)
            osascript -e 'on run argv' \
                -e 'set t to item 2 of argv' \
                -e 'set r to display dialog (item 1 of argv) default answer t buttons {"Copy", "I saved it"} default button "I saved it" with title "ZuesScan - your admin token"' \
                -e 'if button returned of r is "Copy" then' \
                -e 'set the clipboard to t' \
                -e 'display dialog "Copied. Keep it somewhere safe." buttons {"I saved it"} default button 1 with title "ZuesScan - your admin token"' \
                -e 'end if' -e 'end run' "$_text" "$2" >/dev/null 2>&1 && return 0
            ;;
        zenity)
            # An entry's text is plain (no markup) and is not wrapped: wrapped here.
            zenity --entry --title='ZuesScan - your admin token' --ok-label='I saved it' \
                --text="$(printf '%s\n' "$_text" | fold -s -w 72)" --entry-text="$2" \
                >/dev/null 2>&1 && return 0
            ;;
        kdialog)
            kdialog --title 'ZuesScan - your admin token' --inputbox "$_text" "$2" \
                >/dev/null 2>&1 && return 0
            ;;
    esac
    # No window, it could not open, or it was cancelled: the terminal, then wait so it
    # does not close. A token is never lost to a dialog that did not show it.
    printf "First admin '%s'. Token (shown once):\n%s\n%s\n" "$1" "$2" "$(lost_token_hint "$1")"
    pause 'Press Enter once you saved it '
}

start_zues_scan() {
    if [ -t 1 ]; then printf '\033]0;ZuesScan\007'; fi  # the terminal's title
    echo "ZuesScan - $ROOT"

    find_docker || fail 'ZuesScan runs in Docker, and Docker is not installed. Install it (Docker Engine is free; Docker Desktop is free for personal use, education and small companies), start it once, then start ZuesScan again.' "$(docker_download)"
    wait_docker
    docker compose version >/dev/null 2>&1 ||
        fail 'Docker Compose v2 (the "docker compose" command) is missing. Install the docker-compose-plugin package, then start ZuesScan again.' \
            https://docs.docker.com/compose/install/linux/

    if [ -n "${ZUES_IMAGE:-}" ]; then
        echo "Starting the service (image $ZUES_IMAGE)..."
        compose up -d
    else
        echo 'Starting the service (the first start builds the image: several minutes)...'
        compose up -d --build
    fi
    _code=$?
    [ "$_code" = 0 ] ||
        fail "docker compose up failed (exit code $_code): see the messages above. Is port 8000 used by another program?"
    wait_dashboard

    _users=$(compose exec -T web zues user list 2>&1) ||
        fail "Could not list ZuesScan's users:
$_users"
    if ! printf '%s\n' "$_users" | has_admin; then
        _name=$(zues_name "$(id -un)")
        _made=$(compose exec -T web zues user add "$_name" --role admin 2>&1)
        _code=$?
        _token=$(printf '%s\n' "$_made" | token_from_output)
        if [ "$_code" != 0 ] || [ -z "$_token" ]; then
            fail "Could not make the first admin:
$_made"
        fi
        show_token "$_name" "$_token"
    fi

    echo "ZuesScan is running: $URL"
    [ "$UNATTENDED" = 1 ] || open_url "$URL"
}

if [ "${ZUES_LIB:-0}" != 1 ]; then
    ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd) || exit 1
    start_zues_scan
fi
