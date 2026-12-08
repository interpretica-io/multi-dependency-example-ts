#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 midair <midair@localhost>
#
# Make sure the toolchains the example under test needs are installed on the
# agent and that the web tier and the C/C++ demos are built, building them in
# place when they are not. Run by the webdeps group prologue.
#
# Usage: ensure-web-deps.sh <example root> [component...]
# Components: base (toolchains and inspection tools, the default), build (the
# example itself), exposure (tcpdump, sudo, frida), fuzz (clang with the
# fuzzer runtime), docker (the docker CLI and a daemon that answers), browser (node, playwright, chromium), ts (node, npm, typescript, ts-node; no build), all.
# The component soft turns a failed .NET install or a failed build of the
# example into a "WARNING" line on stdout (exit status 0), so the tests that
# depend on the failed part report the cause themselves instead of the whole
# group having no verdict.
# Exit status 0 when everything is in place; otherwise 1 and a line starting
# with "ensure-web-deps:" says what went wrong.

ROOT="$1"
shift
COMPONENTS="${*:-base build}"
case " ${COMPONENTS} " in *" all "*) COMPONENTS="base build exposure fuzz browser docker ts" ;; esac
want() { case " ${COMPONENTS} " in *" $1 "*) return 0 ;; esac; return 1; }

die() { echo "ensure-web-deps: $*" >&2; exit 1; }

# With the component soft a failure is reported on stdout and the run goes on.
soft_die() {
    if want soft ; then
        echo "ensure-web-deps: WARNING: $*"
        return 0
    fi
    die "$@"
}

# Only the build component reads the example; for the others a missing root
# is no reason to stop, and the tool installs below are warnings (soft) so
# that the caller can name what is still missing.
if ! want build ; then
    COMPONENTS="${COMPONENTS} soft"
    [ -n "${ROOT}" ] && [ -d "${ROOT}" ] || ROOT="/tmp"
fi
[ -n "${ROOT}" ] && [ -d "${ROOT}" ] || die "no example at '${ROOT}'"

SUDO=
[ "$(id -u)" = "0" ] || SUDO="sudo -n"

# command -> Debian/Ubuntu package
declare -A PKG=(
    [gcc]=build-essential [g++]=build-essential [make]=build-essential
    [cmake]=cmake [go]=golang-go [cargo]=cargo [rustc]=rustc
    [python3-config]=python3-dev [clang]=clang [ss]=iproute2
    [readelf]=binutils [objdump]=binutils [nm]=binutils [strings]=binutils
    [curl]=curl [rsync]=rsync [python3]=python3 [lsof]=lsof [ldd]=libc-bin
    [sha256sum]=coreutils [dpkg]=dpkg
)

UPDATED=
apt_update() {
    [ -n "${UPDATED}" ] || { ${SUDO} apt-get update >&2 || echo "ensure-web-deps: WARNING: apt-get update failed, going on with the package lists present" >&2; UPDATED=1; }
}

missing_pkgs() {
    local c
    for c in "${!PKG[@]}" ; do
        command -v "$c" >/dev/null 2>&1 || echo "${PKG[$c]}"
    done | sort -u
}

# The toolchains (C, Go, Rust, .NET) are for the base and build components;
# the ts, exposure, fuzz, browser and docker components need none of them.
if want base || want build ; then
PKGS="$(missing_pkgs | tr '\n' ' ')"
if [ -n "${PKGS}" ] ; then
    echo "ensure-web-deps: installing ${PKGS}"
    export DEBIAN_FRONTEND=noninteractive
    apt_update
    if ! ${SUDO} apt-get install -y ${PKGS} zlib1g-dev >&2 ; then
        # One unavailable package must not stop the others: install each on
        # its own and judge by the commands that are still missing below.
        echo "ensure-web-deps: the combined install failed, installing one by one" >&2
        for pk in ${PKGS} zlib1g-dev ; do
            ${SUDO} apt-get install -y "${pk}" >&2 ||
                echo "ensure-web-deps: apt-get install ${pk} failed" >&2
        done
    fi
fi
# Commands the toolchain stages cannot do without fail the script; the others
# (cmake, rsync, lsof, ss, strings and the like) only warn, because the tests
# that use them name them in their own verdicts.
for c in "${!PKG[@]}" ; do
    command -v "$c" >/dev/null 2>&1 && continue
    case "$c" in
        gcc|g++|make|go|cargo|rustc|python3|python3-config|curl)
            soft_die "$c is still missing after the install" ;;
        *)  echo "ensure-web-deps: WARNING: $c is still missing after the install" ;;
    esac
done

# The Cargo.lock files are lock file version 4: cargo older than 1.78 (the
# one apt ships on older Ubuntu) cannot read them, so install a current one.
cargo_ok() {
    local v
    v="$(cargo --version 2>/dev/null | sed -n 's/^cargo \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')"
    [ -n "${v}" ] || return 1
    set -- ${v}
    [ "$1" -gt 1 ] || [ "$2" -ge 78 ]
}
if ! cargo_ok ; then
    echo "ensure-web-deps: installing a current Rust toolchain with rustup (cargo $(cargo --version 2>&1) is too old for Cargo.lock version 4)"
    curl -fsSL https://sh.rustup.rs -o /tmp/rustup-init.sh &&
        ${SUDO} env RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo \
            sh /tmp/rustup-init.sh -y --profile minimal --no-modify-path >&2 ||
        soft_die "cannot install Rust with rustup (needed for Cargo.lock version 4)"
    # Link the real toolchain binaries, not the rustup proxies, which need
    # RUSTUP_HOME in the environment of every caller.
    TC="$(ls -d /usr/local/rustup/toolchains/*/bin 2>/dev/null | head -n 1)"
    [ -n "${TC}" ] || soft_die "rustup installed no toolchain under /usr/local/rustup"
    if [ -n "${TC}" ] ; then
        for t in cargo rustc rustdoc ; do
            ${SUDO} ln -sf "${TC}/$t" /usr/local/bin/$t
        done
    fi
    hash -r
    cargo_ok || soft_die "cargo is still too old after rustup ($(cargo --version 2>&1)); need 1.78 or newer"
fi

# The projects target net9.0: an older SDK cannot build them.
have_dotnet9() {
    command -v dotnet >/dev/null 2>&1 &&
        dotnet --list-sdks 2>/dev/null | grep -q '^9\.'
}
if ! have_dotnet9 ; then
    echo "ensure-web-deps: installing the .NET 9 SDK"
    export DEBIAN_FRONTEND=noninteractive
    apt_update
    if ! ${SUDO} apt-get install -y dotnet-sdk-9.0 >&2 ; then
        curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh &&
            ${SUDO} bash /tmp/dotnet-install.sh --channel 9.0 \
                --install-dir /usr/share/dotnet >&2 &&
            ${SUDO} ln -sf /usr/share/dotnet/dotnet /usr/local/bin/dotnet ||
            soft_die "cannot install the .NET 9 SDK (apt-get install dotnet-sdk-9.0 and dotnet-install.sh both failed)"
    fi
    have_dotnet9 || soft_die "no .NET 9 SDK after the install (dotnet --list-sdks: $(dotnet --list-sdks 2>&1 | tr '\n' ' '))"
fi

fi
export DEBIAN_FRONTEND=noninteractive

if want exposure ; then
    PK=
    command -v tcpdump >/dev/null 2>&1 || PK="${PK} tcpdump"
    command -v sudo >/dev/null 2>&1 || PK="${PK} sudo"
    command -v pip3 >/dev/null 2>&1 || PK="${PK} python3-pip"
    if [ -n "${PK}" ] ; then
        echo "ensure-web-deps: installing${PK}"
        apt_update
        ${SUDO} apt-get install -y ${PK} >&2 ||
            echo "ensure-web-deps: apt-get install${PK} failed" >&2
    fi
    command -v tcpdump >/dev/null 2>&1 || soft_die "tcpdump is still missing after the install"
    command -v sudo >/dev/null 2>&1 || soft_die "sudo is still missing after the install"
    if ! command -v frida >/dev/null 2>&1 ; then
        pip3 install frida-tools >&2 ||
            pip3 install --break-system-packages frida-tools >&2 ||
            soft_die "pip install frida-tools failed"
    fi
    command -v frida >/dev/null 2>&1 || soft_die "frida is still missing after pip install"
fi

if want fuzz ; then
    if ! command -v clang >/dev/null 2>&1 || ! command -v llvm-symbolizer >/dev/null 2>&1 ; then
        echo "ensure-web-deps: installing clang and the fuzzer runtime"
        apt_update
        ${SUDO} apt-get install -y clang llvm libclang-rt-dev >&2 ||
            die "apt-get install clang llvm libclang-rt-dev failed"
        CV="$(clang --version | sed -n 's/.*version \([0-9][0-9]*\)\..*/\1/p' | head -n 1)"
        # The fuzzer archive ships per clang version where it is separate.
        [ -z "${CV}" ] || ${SUDO} apt-get install -y "libfuzzer-${CV}-dev" >&2 || true
    fi
    command -v clang >/dev/null 2>&1 || die "clang is still missing after the install"
    T="$(mktemp -d /tmp/mde-fz.XXXXXX)"
    printf 'int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n){return 0;}\n' > "${T}/f.c"
    clang -fsanitize=fuzzer,address "${T}/f.c" -o "${T}/f" >&2 2>&1 ||
        { rm -rf "${T}"; die "clang cannot build with -fsanitize=fuzzer,address (fuzzer runtime missing)"; }
    rm -rf "${T}"
fi

if want browser ; then
    command -v node >/dev/null 2>&1 && command -v npx >/dev/null 2>&1 || {
        echo "ensure-web-deps: installing nodejs and npm"
        apt_update
        ${SUDO} apt-get install -y nodejs npm >&2 || die "apt-get install nodejs npm failed"
    }
    command -v node >/dev/null 2>&1 || die "node is still missing after the install"
    command -v npx >/dev/null 2>&1 || die "npx is still missing after the install"
    PW=/opt/playwright
    ${SUDO} mkdir -p "${PW}" && ${SUDO} chmod 0777 "${PW}" || die "cannot create ${PW}"
    if [ ! -d "${PW}/node_modules/playwright" ] || [ ! -d "${PW}/node_modules/@playwright/test" ] ; then
        ( cd "${PW}" && { [ -f package.json ] || npm init -y >/dev/null; } &&
          npm install playwright @playwright/test ) >&2 ||
            die "npm install playwright in ${PW} failed"
    fi
    if ! ls "${PW}/browsers"/chromium* >/dev/null 2>&1 ; then
        ( cd "${PW}" && PLAYWRIGHT_BROWSERS_PATH="${PW}/browsers" \
              ${SUDO} env PLAYWRIGHT_BROWSERS_PATH="${PW}/browsers" \
              npx playwright install --with-deps chromium ) >&2 ||
            die "npx playwright install --with-deps chromium failed"
    fi
    ls "${PW}/browsers"/chromium* >/dev/null 2>&1 ||
        die "no chromium under ${PW}/browsers after the install"
fi

if want docker ; then
    if ! command -v docker >/dev/null 2>&1 ; then
        echo "ensure-web-deps: installing docker.io"
        apt_update
        ${SUDO} apt-get install -y docker.io >&2 || die "apt-get install docker.io failed"
    fi
    command -v docker >/dev/null 2>&1 || die "docker is still missing after the install"
    if ! docker info >/dev/null 2>&1 ; then
        echo "ensure-web-deps: docker does not answer, starting dockerd"
        ${SUDO} service docker start >&2 2>&1 || true
        if ! docker info >/dev/null 2>&1 ; then
            ( ${SUDO} nohup dockerd >/tmp/mde-dockerd.log 2>&1 & )
            for _ in $(seq 1 30) ; do
                docker info >/dev/null 2>&1 && break
                sleep 1
            done
        fi
    fi
    docker info >/dev/null 2>&1 ||
        die "docker is installed but its daemon does not answer: $(docker info 2>&1 | tail -n 3 | tr '\n' ' ') dockerd log: $(tail -n 5 /tmp/mde-dockerd.log 2>/dev/null | tr '\n' ' ')"
fi

if want ts ; then
    if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1 ; then
        echo "ensure-web-deps: installing nodejs and npm"
        apt_update
        ${SUDO} apt-get install -y nodejs npm >&2 || soft_die "apt-get install nodejs npm failed"
    fi
    command -v node >/dev/null 2>&1 || soft_die "node is still missing after the install"
    command -v npm >/dev/null 2>&1 || soft_die "npm is still missing after the install"
    if ! command -v tsc >/dev/null 2>&1 || ! command -v ts-node >/dev/null 2>&1 ; then
        echo "ensure-web-deps: installing typescript and ts-node with npm"
        ${SUDO} npm install -g typescript ts-node @types/node >&2 ||
            soft_die "npm install -g typescript ts-node @types/node failed"
        hash -r
    fi
    command -v tsc >/dev/null 2>&1 || soft_die "tsc is still missing after the install"
    command -v ts-node >/dev/null 2>&1 || soft_die "ts-node is still missing after the install"
    # The probe: ts-node first; its real error is printed. On a node where
    # ts-node itself is broken (node 22 with an old ts-node), tsc then node
    # on the compiled file is the check that matters for the example, which
    # is built with tsc.
    TT="$(mktemp -d /tmp/mde-ts.XXXXXX)"
    echo 'const n: number = 41; console.log(n + 1);' > "${TT}/t.ts"
    TSN_OUT="$(cd "${TT}" && ts-node t.ts 2>&1)"
    if [ "${TSN_OUT}" != "42" ] ; then
        echo "ensure-web-deps: ts-node failed on a trivial file (node $(node --version 2>&1), ts-node $(ts-node --version 2>&1 | head -n 1), tsc $(tsc --version 2>&1 | head -n 1)): $(echo "${TSN_OUT}" | head -n 15 | tr '\n' '|')" >&2
        TSC_OUT="$(cd "${TT}" && tsc --target es2020 --module commonjs --outDir out t.ts 2>&1 && node out/t.js 2>&1)"
        if [ "${TSC_OUT}" = "42" ] ; then
            echo "ensure-web-deps: WARNING: ts-node is broken on node $(node --version 2>&1) but tsc followed by node works; the example is built with tsc"
        else
            rm -rf "${TT}"
            soft_die "neither ts-node nor tsc then node can run a trivial TypeScript file (node $(node --version 2>&1)); ts-node said: $(echo "${TSN_OUT}" | head -n 8 | tr '\n' '|') tsc/node said: $(echo "${TSC_OUT}" | head -n 8 | tr '\n' '|')"
        fi
    fi
    rm -rf "${TT}"
fi

want build || { echo "ensure-web-deps: ${COMPONENTS} ready"; exit 0; }

built() {
    [ -x "${ROOT}/dist/bin/$1" ]
}

# The ts component only installs node, npm and the TypeScript tools: the
# build of the TypeScript example is a step of the ts_example tests, which
# log its exit code and output themselves.
if built cpp-demo && built gateway-rs && built service-go &&
   built service-cs ; then
    echo "ensure-web-deps: the example is built in ${ROOT}"
    exit 0
fi

# build.sh is written for macOS: translate its soname flag and define
# _GNU_SOURCE for the C stage, as scripts/build-dut.sh does.
SHIM="$(mktemp -d /tmp/mde-cc-shim.XXXXXX)"
trap 'rm -rf "${SHIM}"' EXIT
cat > "${SHIM}/cc" <<SHIM_EOF
#!/bin/sh
for a in "\$@" ; do
    shift
    case "\$a" in
        -Wl,-install_name,@rpath/*)
            set -- "\$@" "-Wl,-soname,\${a#-Wl,-install_name,@rpath/}" ;;
        *)  set -- "\$@" "\$a" ;;
    esac
done
exec $(command -v gcc || command -v cc) -D_GNU_SOURCE "\$@"
SHIM_EOF
chmod +x "${SHIM}/cc"
case "$(uname -m)" in
    aarch64|arm64) export RuntimeIdentifier=linux-arm64 ;;
    *)             export RuntimeIdentifier=linux-x64 ;;
esac

echo "ensure-web-deps: building the example in ${ROOT}"
BUILD_RC=0
( cd "${ROOT}" && PATH="${SHIM}:${PATH}" ./build.sh ) > /tmp/mde-ensure-build.log 2>&1 || BUILD_RC=$?
if [ "${BUILD_RC}" != 0 ] ; then
    tail -n 25 /tmp/mde-ensure-build.log >&2
    want soft && tail -n 25 /tmp/mde-ensure-build.log
    soft_die "build.sh failed (full log /tmp/mde-ensure-build.log)"
fi
if [ "${BUILD_RC}" = 0 ] ; then
    for b in cpp-demo gateway-rs service-go service-cs ; do
        built "$b" || soft_die "dist/bin/$b was not produced by build.sh"
    done
fi
echo "ensure-web-deps: build finished"
