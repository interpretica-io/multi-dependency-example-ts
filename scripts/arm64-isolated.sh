#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 midair <midair@localhost>
#
# Run the arm64 example through scripts/arm64-run.sh with the variables of
# the live TE run unset and a time limit of 60 seconds; print key=value lines.
#
# Usage: arm64-isolated.sh <source> <work dir> <suite root>

SRC="$1"; WORK="$2"; TOP="$3"
[ -f "${SRC}" ] && [ -n "${WORK}" ] && [ -f "${TOP}/scripts/arm64-run.sh" ] || {
    echo "usage: $0 <source> <work dir> <suite root>" >&2
    exit 2
}
rm -rf "${WORK}"
mkdir -p "${WORK}" || exit 2

DROP="$(env | sed -n 's/^\(TE_[A-Z_0-9]*\|RCF_[A-Z_0-9]*\|CONFIGURATOR_[A-Z_0-9]*\|TS_[A-Z_0-9]*\)=.*/-u \1/p' | tr '\n' ' ')"
echo "dropped=$(echo "${DROP}" | wc -w)"
echo "leaked=$(env ${DROP} env | grep -c '^\(TE_\|RCF_\|CONFIGURATOR_\)')"

env ${DROP} timeout 60 bash "${TOP}/scripts/arm64-run.sh" "${SRC}" "${WORK}" \
    > "${WORK}/run.out" 2> "${WORK}/run.err"
RC=$?
echo "run_rc=${RC}"
[ "${RC}" = 124 ] && echo "timed_out=1" || echo "timed_out=0"
echo "run_line=$(tr -d '\r' < "${WORK}/run.out" | tail -n 1)"
echo "run_lines=$(wc -l < "${WORK}/run.out")"
exit 0
