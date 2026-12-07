#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 midair <midair@localhost>
#
# Assemble and link the arm64 example, run it under qemu-aarch64 and print
# what it wrote. Exit status 0 only when every step worked.
#
# Usage: arm64-run.sh <source> <work dir>

SRC="$1"; WORK="$2"
[ -f "${SRC}" ] && [ -n "${WORK}" ] || { echo "usage: $0 <source> <work dir>" >&2; exit 2; }
mkdir -p "${WORK}" || exit 2
QEMU="$(command -v qemu-aarch64 || command -v qemu-aarch64-static)"
[ -n "${QEMU}" ] || { echo "no qemu-aarch64" >&2; exit 3; }
aarch64-linux-gnu-as -o "${WORK}/hello.o" "${SRC}" || exit 4
aarch64-linux-gnu-ld -o "${WORK}/hello" "${WORK}/hello.o" || exit 5
exec "${QEMU}" "${WORK}/hello"
