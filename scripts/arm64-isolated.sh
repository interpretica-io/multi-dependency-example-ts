#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 midair <midair@localhost>
#
# Run the project's own arm64 run script with the variables of the live TE
# run unset and a time limit of 60 seconds; print key=value lines. The
# example directory is copied first, built there with make, and the copy's
# run script runs, so the project checkout is left as it is.
#
# Usage: arm64-isolated.sh <project run script> <work dir>

RUN="$1"; WORK="$2"
[ -f "${RUN}" ] && [ -n "${WORK}" ] || {
    echo "usage: $0 <project run script> <work dir>" >&2
    exit 2
}
rm -rf "${WORK}"
mkdir -p "${WORK}" || exit 2
cp -a "$(dirname "${RUN}")/." "${WORK}/" || exit 2
rm -rf "${WORK}/build"

DROP="$(env | sed -n 's/^\(TE_[A-Z_0-9]*\|RCF_[A-Z_0-9]*\|CONFIGURATOR_[A-Z_0-9]*\|TS_[A-Z_0-9]*\)=.*/-u \1/p' | tr '\n' ' ')"
echo "dropped=$(echo "${DROP}" | wc -w)"
echo "leaked=$(env ${DROP} env | grep -c '^\(TE_\|RCF_\|CONFIGURATOR_\)')"

env ${DROP} make -C "${WORK}" > "${WORK}/make.out" 2>&1
echo "make_rc=$?"
env ${DROP} timeout 60 bash "${WORK}/$(basename "${RUN}")" \
    > "${WORK}/run.out" 2> "${WORK}/run.err"
RC=$?
echo "run_rc=${RC}"
[ "${RC}" = 124 ] && echo "timed_out=1" || echo "timed_out=0"
echo "run_line=$(tr -d '\r' < "${WORK}/run.out" | tail -n 1)"
echo "run_lines=$(wc -l < "${WORK}/run.out")"
exit 0
