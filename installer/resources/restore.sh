#!/bin/sh
# kitewrt self-restore after a firmware upgrade.
#
# A sysupgrade keeps /etc/kitewrt (the installer's keep.d entry) — state.json
# with the subscriptions, the rule-sets, the logs — but wipes everything else:
# python3, the daemon, sing-box, the init scripts. Measured on the Flint 2
# (GL.iNet 4.9.1 and 4.11.0): the router came back as a plain router, VPN gone,
# until someone re-ran the installer from a laptop.
#
# New installations preserve the exact deployed userspace in a verified
# snapshot. Firmware/ABI-specific packages still come from the firmware feed.
# Source-only legacy kits use the original installer below.
#
# Everything is logged to /etc/kitewrt/data/logs/restore.log (on flash, kept).

KIT=/etc/kitewrt/restore/kit.tgz
STATE=/etc/kitewrt/data/state.json
LOG=/etc/kitewrt/data/logs/restore.log
WORK=/tmp/kitewrt-restore
LOCK=/tmp/kitewrt-restore.lock

installed() {
    [ -d /usr/lib/kitewrt/kitewrt ] && [ -x /usr/bin/sing-box ] && [ -x /etc/init.d/kitewrt ] || return 1
    [ -x /usr/lib/kitewrt/python/bin/python3 ] || python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null
}

RECOVERY=/etc/kitewrt/restore
PENDING=$RECOVERY/restore-pending
[ -f "$STATE" ] || exit 0
[ -f "$RECOVERY/current" ] || [ -f "$KIT" ] || exit 0

say() { echo "$(date '+%F %T') $*"; logger -t kitewrt-restore "$*"; }

restore_snapshot() (
    set -eu
    read -r sha arch < "$RECOVERY/current"
    [ "$arch" = "$(uname -m)" ] && [ "${#sha}" = 64 ] || exit 1
    case "$sha" in *[!0-9a-f]*) exit 1;; esac
    cd "$RECOVERY"
    printf '%s  kit-%s.tgz\n' "$sha" "$sha" | sha256sum -c - || exit 1
    work=$(mktemp -d /usr/lib/.kitewrt-restore.XXXXXX)
    trap 'rm -rf "$work"' EXIT
    tar -xzf "kit-$sha.tgz" -C "$work"
    app=/usr/lib/kitewrt
    mkdir -p "$app"
    touch "$PENDING"
    # Stage on the overlay; a complete managed Python + vendor + sing-box
    # routinely exceeds a small router's tmpfs. Release the old app trees
    # only after the replacement has been fully extracted.
    for src in "$work"/usr/lib/kitewrt/*; do
        name=${src##*/}
        case "$name" in python|python-[0-9]*|kitewrt|vendor) ;; *) exit 1;; esac
        mv "$src" "$work/replacing"
        if [ -e "$app/$name" ] || [ -L "$app/$name" ]; then
            mv "$app/$name" "$work/previous"
        fi
        mv "$work/replacing" "$app/$name"
        rm -rf "$work/previous"
    done
    mv -f "$work/usr/bin/sing-box" /usr/bin/sing-box
    for name in singbox kitewrt kitewrt-guard; do
        cp -p "$work/etc/init.d/$name" "/etc/init.d/.$name.restore"
        mv -f "/etc/init.d/.$name.restore" "/etc/init.d/$name"
    done
    py="$app/python/bin/python3"
    if [ ! -x "$py" ]; then
        command -v python3 >/dev/null || { opkg update && opkg install python3; }
        py=python3
    fi
    cd "$work"
    PYTHONPATH="$app:$app/vendor" "$py" -B -m installer.recovery finish
    rm -f "$PENDING"
)

if [ "${1:-}" = --snapshot ]; then
    restore_snapshot
    exit $?
fi
[ -f "$PENDING" ] || ! installed || exit 0
mkdir "$LOCK" 2>/dev/null || exit 0
trap 'rm -rf "$LOCK"' EXIT
mkdir -p "$(dirname "$LOG")"
exec >>"$LOG" 2>&1
say "restoring KiteWrt after a firmware upgrade"

# Up to ~2 h of attempts: the WAN may take a while (PPPoE, a modem still
# booting), and a failed attempt is retried rather than given up on.
attempt=0
while [ $attempt -lt 12 ]; do
    attempt=$((attempt + 1))
    if [ -f "$RECOVERY/current" ]; then
        say "attempt $attempt: verifying and restoring the installed runtime"
        if /bin/sh "$0" --snapshot; then say "restored"; exit 0; fi
        say "snapshot restore failed; retrying in 10 minutes"
        sleep 600
        continue
    fi
    n=0
    until ping -c1 -W3 1.1.1.1 >/dev/null 2>&1 || ping -c1 -W3 8.8.8.8 >/dev/null 2>&1; do
        n=$((n + 1)); [ $n -ge 60 ] && break; sleep 10
    done
    say "attempt $attempt: installing python3"
    if ! python3 -c 'import urllib.request' 2>/dev/null; then
        opkg update && opkg install python3
    fi
    if python3 -c 'import urllib.request' 2>/dev/null; then
        rm -rf "$WORK" && mkdir -p "$WORK" && tar -xzf "$KIT" -C "$WORK"
        say "attempt $attempt: running the installer locally"
        if (cd "$WORK" && python3 -m installer --local); then
            say "restored"
            rm -rf "$WORK"
            exit 0
        fi
    fi
    say "attempt $attempt failed; retrying in 10 minutes"
    sleep 600
done
say "giving up; re-run the installer from a computer (see the README)"
