#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: bash $0 <vcrypt.exe>" >&2
    exit 2
fi

check_subsystem() {
    local binary="$1" expected="$2" actual
    actual="$(llvm-readobj --file-headers "$binary" | tr -d '\r' | sed -n 's/^[[:space:]]*Subsystem: //p')"
    if [[ "$actual" != "$expected" ]]; then
        printf '%s: expected %s, got %s\n' "${binary##*/}" "$expected" "${actual:-no PE subsystem}" >&2
        return 1
    fi
    printf '%s: %s\n' "$binary" "$actual"
}

check_subsystem "$1" 'IMAGE_SUBSYSTEM_WINDOWS_CUI (0x3)'
