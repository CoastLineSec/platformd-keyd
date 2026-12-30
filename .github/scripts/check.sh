#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later

set -euo pipefail

check_dir=$(realpath -m -- "$1")
source_dir=$(cd -- "$(dirname -- "$0")/../.." && pwd)
cd -- "$source_dir"
git -c safe.directory="$source_dir" diff --check
shellcheck .github/scripts/check.sh
actionlint .github/workflows/ci.yml
xmllint --nonet --noout --valid man/*.xml

build="$check_dir/build"
stage="$check_dir/stage"
meson setup "$build" --prefix=/usr --werror -Dman=enabled -Dprompt=enabled -Db_sanitize="$2" -Db_lundef=false
meson compile -C "$build"
meson test -C "$build" --print-errorlogs
for action in enroll create sign change list status remove reset; do
        test -s "$build/test/wayland/screenshots/$action.png"
done

meson setup "$check_dir/minimal" --prefix=/usr --werror -Dprompt=disabled -Dtests=false
meson compile -C "$check_dir/minimal"
meson introspect --installed "$check_dir/minimal" | python3 -I -B -c '
import json, sys
optional = ("platformd-key-prompt", "platformd-key-agent", "platformd-keyd-agent")
for path in json.load(sys.stdin).values():
    assert not any(name in path for name in optional), path
'
if grep -E 'platformd-key(d-agent|-prompt)\.socket' "$check_dir/minimal/platformd-keyd.service"; then exit 1; fi

meson setup "$check_dir/release" --prefix=/usr --werror -Dman=enabled -Dprompt=enabled -Dtests=false
meson compile -C "$check_dir/release"
meson install -C "$check_dir/release" --no-rebuild --destdir="$stage"

test -x "$stage/usr/libexec/platformd-keyd"
test -x "$stage/usr/bin/platformd-key"
test -x "$stage/usr/libexec/platformd-key-agent"
test -x "$stage/usr/libexec/platformd-key-prompt"
test -f "$stage/usr/lib/sysusers.d/platformd-keyd.conf"
test -f "$stage/usr/lib/sysusers.d/platformd-key-prompt.conf"
test -f "$stage/usr/share/varlink/io.platformd.Key.varlink"
test -f "$stage/usr/share/varlink/io.platformd.Key.Maintenance.varlink"
if readelf -d "$stage/usr/libexec/platformd-keyd" | grep -E 'swtpm|libgtk'; then exit 1; fi
if readelf -d "$stage/usr/libexec/platformd-key-prompt" | grep -E 'swtpm|libtss2'; then exit 1; fi
if readelf -d "$stage/usr/libexec/platformd-key-agent" | grep -E 'swtpm|libtss2|libgtk'; then exit 1; fi
if find "$stage" -name 'test-*' -print | grep .; then exit 1; fi
for page in man1/platformd-key.1 man8/platformd-keyd.service.8; do
        if ! groff -man -Tutf8 "$stage/usr/share/man/$page" >/dev/null 2>"$check_dir/man-errors" ||
                        [[ -s $check_dir/man-errors ]]; then
                cat "$check_dir/man-errors" >&2
                exit 1
        fi
done
test -f "$stage/usr/share/man/man8/platformd-keyd.8"

units="$stage/usr/lib/systemd/system"
mkdir -p "$check_dir/units" "$check_dir/user"
for name in platformd-keyd.service platformd-key-prompt@.service; do
        sed "s|^ExecStart=/usr/libexec/|ExecStart=$stage/usr/libexec/|" \
                "$units/$name" > "$check_dir/units/$name"
done
cp "$units/platformd-keyd.socket" "$units/platformd-keyd-maintenance.socket" \
        "$units/platformd-keyd-agent.socket" "$units/platformd-key-prompt.socket" "$check_dir/units/"
SYSTEMD_UNIT_PATH="$check_dir/units:/usr/lib/systemd/system" \
        systemd-analyze --man=no --generators=no verify "$check_dir/units/"platformd-key*

mkdir -m0700 "$check_dir/runtime"
sed "s|^ExecStart=/usr/libexec/|ExecStart=$stage/usr/libexec/|" \
        "$stage/usr/lib/systemd/user/platformd-key-agent.service" > "$check_dir/user/platformd-key-agent.service"
XDG_RUNTIME_DIR="$check_dir/runtime" SYSTEMD_UNIT_PATH="$check_dir/user:/usr/lib/systemd/user" \
        systemd-analyze --user --man=no --generators=no verify "$check_dir/user/platformd-key-agent.service"
