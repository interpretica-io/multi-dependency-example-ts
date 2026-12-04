#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 midair <midair@localhost>
#
# Build two copies of the example, one with the full PATH (the control) and
# one with a PATH that holds no riscv64 tool, and print key=value lines about
# both; run the suite's run script on each copy after its build.
#
# Usage: riscv64-isolated.sh <example root> <work dir> <suite root>
#
# The agent environment is inherited. The hidden build gets a PATH that is one
# directory of symlinks to the executables of the normal PATH minus the
# riscv64 tools. The variables the Go, Rust and .NET steps need for their
# caches are set under the work directory only when the agent has not set
# them.

SRC="$1"
WORK="$2"
TOP="$3"
[ -d "${SRC}" ] && [ -n "${WORK}" ] && [ -d "${TOP}" ] || {
    echo "usage: $0 <example root> <work dir> <suite root>" >&2
    exit 2
}

rm -rf "${WORK}"
mkdir -p "${WORK}/bin" "${WORK}/shim" "${WORK}/full" "${WORK}/hid" || exit 2
REAL_CC="$(command -v gcc || command -v cc)"

# Cache and home variables, set only when the agent has none.
if [ -z "${HOME:-}" ] || [ ! -d "${HOME}" ] || [ ! -w "${HOME}" ]; then
    export HOME="${WORK}/home"
fi
mkdir -p "${HOME}" 2>/dev/null
: "${GOCACHE:=${HOME}/gocache}"
: "${GOPATH:=${HOME}/go}"
: "${CARGO_HOME:=${HOME}/cargo}"
: "${DOTNET_CLI_HOME:=${HOME}/dotnet}"
: "${XDG_CACHE_HOME:=${HOME}/cache}"
export GOCACHE GOPATH CARGO_HOME DOTNET_CLI_HOME XDG_CACHE_HOME
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 DOTNET_NOLOGO=1
mkdir -p "${GOCACHE}" "${GOPATH}" "${CARGO_HOME}" "${DOTNET_CLI_HOME}" \
         "${XDG_CACHE_HOME}" 2>/dev/null

# The PATH filter: one directory of symlinks to every executable of the real
# PATH, except the riscv64 cross tools and the riscv64 emulators.
IFS=: read -r -a DIRS <<< "${PATH}"
for d in "${DIRS[@]}"; do
    [ -d "${d}" ] || continue
    for f in "${d}"/*; do
        b="${f##*/}"
        case "${b}" in riscv64-linux-gnu-*|qemu-riscv64*) continue ;; esac
        [ -f "${f}" ] && [ -x "${f}" ] || continue
        [ -e "${WORK}/bin/${b}" ] || ln -s "${f}" "${WORK}/bin/${b}"
    done
done

# build.sh is written for macOS: the same translation as scripts/build-dut.sh.
cat > "${WORK}/shim/cc" <<SHIM_EOF
#!/bin/sh
for a in "\$@" ; do
    shift
    case "\$a" in
        -Wl,-install_name,@rpath/*)
            set -- "\$@" "-Wl,-soname,\${a#-Wl,-install_name,@rpath/}" ;;
        *)  set -- "\$@" "\$a" ;;
    esac
done
exec ${REAL_CC} -D_GNU_SOURCE "\$@"
SHIM_EOF
chmod +x "${WORK}/shim/cc"
rm -f "${WORK}/bin/cc"
cp "${WORK}/shim/cc" "${WORK}/bin/cc"

# The Python include path, found with the real PATH, for the copies.
PYINC="$(python3-config --includes 2>/dev/null | tr ' ' '\n' \
         | sed -n 's/^-I//p' | awk '!s[$0]++' | paste -sd: -)"
if [ -z "${PYINC}" ]; then
    PYINC="$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["include"])' 2>/dev/null)"
fi
echo "python_include=${PYINC:+1}"

HIDDEN="$(PATH="${WORK}/bin" command -v riscv64-linux-gnu-as \
          || PATH="${WORK}/bin" command -v riscv64-linux-gnu-ld \
          || PATH="${WORK}/bin" command -v qemu-riscv64)"
if [ -z "${HIDDEN}" ]; then echo "hidden=1"; else echo "hidden=0"; fi
if command -v riscv64-linux-gnu-as >/dev/null 2>&1 &&
   command -v riscv64-linux-gnu-ld >/dev/null 2>&1; then
    echo "real_tools=1"
else
    echo "real_tools=0"
fi

# The variables of the live TE run: neither the builds nor the nested run
# script may touch its directories or sockets.
DROP="$(env | sed -n 's/^\(TE_[A-Z_0-9]*\|RCF_[A-Z_0-9]*\|CONFIGURATOR_[A-Z_0-9]*\)=.*/-u \1/p' \
        | tr '\n' ' ')"
DROP_RUN="$(echo "${DROP}" | sed -e 's/-u TE_BASE //' -e 's/-u TE_TS_MDE_SRC //')"

# ./scripts/run.sh guess in the suite (with --help, so that it does not start
# a second full run), with the example root given.
run_script() {
    local tag="$1" root="$2"
    ( cd "${TOP}" && env ${DROP_RUN} TS_TOPDIR="${TOP}" TE_TS_MDE_SRC="${root}" \
          timeout 300 ./scripts/run.sh guess --help </dev/null ) \
        > "${WORK}/run-${tag}.log" 2>&1
    echo $?
}

copy_tree() {
    if command -v rsync >/dev/null 2>&1; then
        rsync -a --delete --exclude dist --exclude 'cpp/build' --exclude bin \
              --exclude obj --exclude out --exclude __pycache__ \
              --exclude 'src/asm/riscv64/build' "${SRC}/" "$1/"
    else
        cp -a "${SRC}/." "$1/"
        rm -rf "$1/dist" "$1/cpp/build" "$1/src/asm/riscv64/build"
    fi
}

case "$(uname -m)" in
    aarch64|arm64) export RuntimeIdentifier=linux-arm64 ;;
    *)             export RuntimeIdentifier=linux-x64 ;;
esac

# build_copy <tag> <dir> <PATH>: build.sh with a time limit, with the C#
# stand-in when the first try fails for another reason than Python.h.
build_copy() {
    local tag="$1" dir="$2" bpath="$3" log="${WORK}/build-$1.log" rc
    : > "${log}"
    ( cd "${dir}" && env ${DROP} PATH="${bpath}" CPATH="${PYINC}" \
          C_INCLUDE_PATH="${PYINC}" timeout 1200 ./build.sh ) >> "${log}" 2>&1
    rc=$?
    if [ "${rc}" != 0 ] && ! grep -q 'Python.h' "${log}"; then
        ( cd "${dir}" && env ${DROP} PATH="${bpath}" CPATH="${PYINC}" \
              C_INCLUDE_PATH="${PYINC}" RING_SKIP_CSHARP=1 \
              timeout 1200 ./build.sh ) >> "${log}" 2>&1
        rc=$?
    fi
    echo "${rc}"
}

# The last "==> " stage line of a build log, for the failing step.
last_step() {
    local l
    l="$(grep '^==> ' "$1" | tail -n 1 | sed 's/^==> //' | tr -c 'A-Za-z0-9[]/:. +\n-' '_')"
    echo "${l:-before the first step}"
}

report() {
    local tag="$1" dir="$2" log="${WORK}/build-$1.log"
    for pair in cpp_demo:cpp-demo rust_demo:rust-demo gateway_rs:gateway-rs \
                service_go:service-go; do
        if [ -x "${dir}/dist/bin/${pair#*:}" ]; then
            echo "${tag}_${pair%%:*}=1"
        else
            echo "${tag}_${pair%%:*}=0"
        fi
    done
    [ -e "${dir}/dist/lib/libpycore.so" ] && echo "${tag}_step1=1" || echo "${tag}_step1=0"
    grep -q 'Python.h' "${log}" && echo "${tag}_pyh=1" || echo "${tag}_pyh=0"
    [ -e "${dir}/src/asm/riscv64/build/hello_riscv64" ] \
        && echo "${tag}_asm_built=1" || echo "${tag}_asm_built=0"
    echo "${tag}_step=$(last_step "${log}")"
    echo "${tag}_asm_files=$(find "${dir}" -name hello_riscv64 -type f 2>/dev/null | wc -l)"
    echo "${tag}_skip_lines=$(grep -c 'riscv64 example skipped' "${log}")"
    echo "${tag}_skip_exact=$(grep -cx 'riscv64 example skipped: no toolchain' "${log}")"
}

# Control: the full PATH.
copy_tree "${WORK}/full"
echo "full_rc=$(build_copy full "${WORK}/full" "${WORK}/shim:${PATH}")"
report full "${WORK}/full"
echo "run_rc_full=$(run_script baseline "${WORK}/full")"

# Test: the filtered PATH.
copy_tree "${WORK}/hid"
echo "hid_rc=$(build_copy hid "${WORK}/hid" "${WORK}/bin")"
report hid "${WORK}/hid"
echo "run_rc_hidden=$(run_script hidden "${WORK}/hid")"
exit 0
