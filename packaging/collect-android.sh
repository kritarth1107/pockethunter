#!/bin/sh
# PocketHunter: collect from an Android phone connected by USB (Ubuntu/Linux).
# Run from a terminal:   sh /media/<user>/<PENDRIVE>/collect-android.sh
exec sh "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/collect-linux.sh" -android "$@"
