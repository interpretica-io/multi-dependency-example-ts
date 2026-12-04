#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 midair <midair@localhost>
#
# Build a copy of the example with a PATH that holds no riscv64 tool and
# print key=value lines about the result; also run the suite's run script
# with the normal PATH and with the hidden one and print both exit codes.
#
# Usage: riscv64-isolated.sh <example root> <work dir> <suite root>

SRC="$1"
WORK="$2"
TOP="$3"
[ -d "${SRC}" ] && [ -n "${WORK}" ] && [ -d "${TOP}" ] || {
    echo "usage: $0 <example root> <work dir> <suite root>" >&2
    exit 2
}

REAL_CC="$(command -v gcc || command -v cc)"
rm -rf "${WORK}"
mkdir -p "${WORK}/bin" "${WORK}/proj" || exit 2

# Every command of PATH except the riscv64 ones, as symlinks in one directory.
IFS=: read -r -a DIRS <<< "${PATH}"
for d in "${DIRS[@]}"; do
    [ -d "${d}" ] || continue
    for f in "${d}"/*; do
        b="${f##*/}"
        case "${b}" in *riscv*) continue ;; esac
        [ -f "${f}" ] && [ -x "${f}" ] || continue
        [ -e "${WORK}/bin/${b}" ] || ln -s "${f}" "${WORK}/bin/${b}"
    done
done

# build.sh is written for macOS: the same translation as scripts/build-dut.sh.
rm -f "${WORK}/bin/cc"
cat > "${WORK}/bin/cc" <<SHIM_EOF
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
chmod +x "${WORK}/bin/cc"

HIDDEN="$(PATH="${WORK}/bin" command -v riscv64-linux-gnu-as \
          || PATH="${WORK}/bin" command -v riscv64-linux-gnu-ld \
          || PATH="${WORK}/bin" command -v qemu-riscv64)"
if [ -z "${HIDDEN}" ]; then echo "hidden=1"; else echo "hidden=0"; fi

run_script() {
    local tag="$1"
    shift
    # Drop the variables of the TE run this script is called from, so the
    # nested script cannot touch the live run's directories or sockets.
    local drop
    drop="$(env | sed -n 's/^\(TE_[A-Z_]*\|RCF_[A-Z_]*\|CONFIGURATOR_[A-Z_]*\)=.*/-u \1/p' \
            | grep -v -e '^-u TE_BASE$' -e '^-u TE_TS_MDE_SRC$' | tr '\n' ' ')"
    ( cd "${TOP}" && TS_TOPDIR="${TOP}" env ${drop} "$@" \
          timeout 300 ./scripts/run.sh guess --help </dev/null ) \
        > "${WORK}/run-${tag}.log" 2>&1
    echo $?
}
echo "run_rc_before=$(run_script before env)"

if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete --exclude dist --exclude 'cpp/build' --exclude bin \
          --exclude obj --exclude out --exclude __pycache__ \
          --exclude 'src/asm/riscv64/build' "${SRC}/" "${WORK}/proj/"
else
    cp -a "${SRC}/." "${WORK}/proj/"
    rm -rf "${WORK}/proj/dist" "${WORK}/proj/cpp/build" \
           "${WORK}/proj/src/asm/riscv64/build"
fi

case "$(uname -m)" in
    aarch64|arm64) export RuntimeIdentifier=linux-arm64 ;;
    *)             export RuntimeIdentifier=linux-x64 ;;
esac
LOG="${WORK}/build.log"
( cd "${WORK}/proj" && PATH="${WORK}/bin" ./build.sh ) > "${LOG}" 2>&1
BRC=$?
if [ "${BRC}" != 0 ]; then
    # The C# stage is the one most likely to be missing; the example has a
    # C stand-in for it.
    ( cd "${WORK}/proj" && PATH="${WORK}/bin" RING_SKIP_CSHARP=1 ./build.sh ) \
        >> "${LOG}" 2>&1
    BRC=$?
fi
echo "build_rc=${BRC}"
for pair in cpp_demo:cpp-demo rust_demo:rust-demo gateway_rs:gateway-rs \
            service_go:service-go; do
    if [ -x "${WORK}/proj/dist/bin/${pair#*:}" ]; then
        echo "${pair%%:*}=1"
    else
        echo "${pair%%:*}=0"
    fi
done
if [ -e "${WORK}/proj/src/asm/riscv64/build/hello_riscv64" ]; then
    echo "asm_built=1"
else
    echo "asm_built=0"
fi
if grep -q 'riscv64 example skipped' "${LOG}"; then
    echo "skip_line=1"
else
    echo "skip_line=0"
fi

echo "run_rc_after=$(run_script after env "PATH=${WORK}/bin")"
exit 0
