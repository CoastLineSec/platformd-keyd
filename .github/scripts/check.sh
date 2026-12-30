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
meson setup "$build" --prefix=/usr --werror -Dman=enabled -Db_sanitize="$2" -Db_lundef=false
meson compile -C "$build"
meson test -C "$build" --print-errorlogs

meson setup "$check_dir/release" --prefix=/usr --werror -Dman=enabled -Dtests=false
meson compile -C "$check_dir/release"
meson install -C "$check_dir/release" --no-rebuild --destdir="$stage"

test -x "$stage/usr/libexec/platformd-keyd"
test -x "$stage/usr/bin/platformd-key"
test -f "$stage/usr/lib/sysusers.d/platformd-keyd.conf"
test -f "$stage/usr/share/varlink/io.platformd.Key.varlink"
test -f "$stage/usr/share/varlink/io.platformd.Key.Maintenance.varlink"
if readelf -d "$stage/usr/libexec/platformd-keyd" | grep -F swtpm; then exit 1; fi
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
mkdir -p "$check_dir/units"
sed "s|^ExecStart=/usr/libexec/|ExecStart=$stage/usr/libexec/|" \
        "$units/platformd-keyd.service" > "$check_dir/units/platformd-keyd.service"
cp "$units/platformd-keyd.socket" "$units/platformd-keyd-maintenance.socket" "$check_dir/units/"
SYSTEMD_UNIT_PATH="$check_dir/units:/usr/lib/systemd/system" \
        systemd-analyze --man=no --generators=no verify "$check_dir/units/"platformd-keyd*
