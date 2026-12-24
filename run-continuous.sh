#!/data/data/com.termux/files/usr/bin/bash
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
TARGET="${1:-}"
INTERVAL="${2:-300}"

if [ -z "$TARGET" ]; then
    echo "Usage: ./run-continuous.sh /absolute/path/to/project [interval_seconds]"
    exit 2
fi

python "$HERE/engine/swi_bhrk.py" \
    --target "$TARGET" \
    --continuous \
    --interval "$INTERVAL"
