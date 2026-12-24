#!/data/data/com.termux/files/usr/bin/bash
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
TARGET="${1:-}"

if [ -z "$TARGET" ]; then
    echo "Usage: ./run-once.sh /absolute/path/to/project"
    exit 2
fi

python "$HERE/engine/swi_bhrk.py" --target "$TARGET"
