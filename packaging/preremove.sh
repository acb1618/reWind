#!/bin/sh
# Runs before the .deb is removed. Stops and disables the units this
# package installed, if they were ever enabled, so a removed binary
# doesn't leave a timer trying to run it. Does not touch
# /var/lib/rewind — see the note in nfpm.yaml.
set -e

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl disable --now rewind.timer rewind.service 2>/dev/null || true
fi

exit 0
