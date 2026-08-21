#!/bin/sh
# Runs after the .deb is unpacked. Reloads unit files so the shipped
# systemd.timer/.service are visible to systemctl, and nothing more —
# the package does not enable or start anything on its own. Running
# an unattended daemon that snapshots your system as a side effect of
# `apt install` is not a decision this script gets to make for you;
# that's what `rewind init` and `systemctl enable --now rewind.timer`
# are for.
set -e

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi

exit 0
