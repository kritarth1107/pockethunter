#!/bin/sh
# Pocket Hunter — evidence collector launcher for Ubuntu / Linux.
# Run from a terminal:   sh /media/<user>/<PENDRIVE>/collect-linux.sh
# Nothing is installed or written on this PC; all output goes to the pen drive.

D=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export PH_HOME="$D"

if [ "$(id -u)" -ne 0 ] && [ -z "$PH_NO_SUDO" ]; then
  echo "Pocket Hunter needs administrator rights (sudo) to read all users and system logs."
  if command -v sudo >/dev/null 2>&1 && sudo -v; then
    exec sudo PH_HOME="$D" SUDO_DESKTOP_USER="$(id -un)" DISPLAY="$DISPLAY" WAYLAND_DISPLAY="$WAYLAND_DISPLAY" \
      XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" sh "$D/collect-linux.sh" "$@"
  fi
  echo "Continuing without sudo — some evidence will be missed."
fi

case "$(uname -m)" in
  aarch64|arm64) B="$D/collect-linux-arm64" ;;
  *)             B="$D/collect-linux" ;;
esac

if [ -x "$B" ]; then
  exec "$B" "$@"
fi

# The pen drive is mounted without permission to run programs (usual for
# FAT/exFAT sticks). Run the collector from memory instead; nothing is
# written to this PC's disk.
exec python3 -c 'import os,sys
b=open(sys.argv[1],"rb").read()
fd=os.memfd_create("pockethunter-collect",0)
os.write(fd,b)
os.execv("/proc/self/fd/%d"%fd,[sys.argv[1]]+sys.argv[2:])' "$B" "$@"
