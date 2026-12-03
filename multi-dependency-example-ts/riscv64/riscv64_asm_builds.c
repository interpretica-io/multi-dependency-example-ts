/** @file
 * @brief riscv64 Group
 *
 * Settles H1: the project has a riscv64 assembly example and its build
 * target assembles and links it. Skips when the agent has no riscv64
 * assembler or linker. The output must be a 64-bit RISC-V ELF; a host
 * binary is the known-bad control of that check.
 *
 * Copyright (C) 2026 midair <midair@localhost>
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "riscv64/riscv64_asm_builds"

#include "te_config.h"

#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_mde.h"
#include "riscv64_common.h"

int
main(int argc, char **argv)
{
    tsapi_mde_session   session;
    bool                session_up = false;
    tsapi_mde_dut       dut;
    tsapi_mde_sh_result sh = TSAPI_MDE_SH_RESULT_INIT;
    te_string           dir = TE_STRING_INIT;
    te_string           bin = TE_STRING_INIT;
    te_string           src = TE_STRING_INIT;
    te_string           host = TE_STRING_INIT;
    te_string           elf = TE_STRING_INIT;

    TEST_START;

    memset(&dut, 0, sizeof(dut));

    TEST_STEP("Locate the example under test");
    TSAPI_MDE_OPEN_OR_SKIP(session, "rv_builds", dut, session_up);
    te_string_append(&dir, "%s/" RV_DIR, dut.root);
    te_string_append(&src, "%s/" RV_SRC, dut.root);
    te_string_append(&bin, "%s/" RV_BIN, dut.root);
    te_string_append(&host, "%s/cpp-demo", dut.bin);

    TEST_STEP("Probe for a riscv64 assembler and linker");
    CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                          "riscv64-linux-gnu-as --version | head -n 1"));
    if (!tsapi_mde_sh_ok(&sh))
        TEST_SKIP("H1: no riscv64-linux-gnu-as on the agent");
    RING("assembler: %s", te_string_value(&sh.out));
    CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                          "riscv64-linux-gnu-ld --version | head -n 1"));
    if (!tsapi_mde_sh_ok(&sh))
        TEST_SKIP("H1: no riscv64-linux-gnu-ld on the agent");

    TEST_STEP("The project must carry the assembly source");
    if (!tsapi_mde_exists(&session, src.ptr))
        TEST_VERDICT("H1 failed: the project has no riscv64 assembly "
                     "example (" RV_SRC ")");

    TEST_STEP("Run the project's riscv64 build target");
    CHECK_RC(tsapi_mde_sh(&session, 300000, &sh,
                          "make -C '%s' clean all >/tmp/mde-riscv64-make.log "
                          "2>&1; r=$?; tail -n 15 /tmp/mde-riscv64-make.log; "
                          "exit $r", dir.ptr));
    RING("make: %s", rv_tail(te_string_value(&sh.out), 1500));
    if (!tsapi_mde_sh_ok(&sh))
        TEST_VERDICT("H1 failed: the riscv64 build target does not build");

    TEST_STEP("The output file must exist");
    if (!tsapi_mde_exists(&session, bin.ptr))
        TEST_VERDICT("H1 failed: the build produced no " RV_BIN);

    TEST_STEP("Read the ELF header of the output");
    CHECK_RC(tsapi_mde_sh(&session, 30000, &sh, "readelf -h '%s' 2>&1",
                          bin.ptr));
    if (!tsapi_mde_sh_ok(&sh))
        TEST_VERDICT("H1 failed: readelf cannot read the output");
    te_string_append(&elf, "%s", te_string_value(&sh.out));
    CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                          "readelf -h '%s' | grep -q 'Machine:.*RISC-V'",
                          bin.ptr));
    if (!tsapi_mde_sh_ok(&sh))
        TEST_VERDICT("H1 failed: the output is not a RISC-V ELF");
    CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                          "readelf -h '%s' | grep -q 'Class:.*ELF64'",
                          bin.ptr));
    if (!tsapi_mde_sh_ok(&sh))
        TEST_VERDICT("H1 failed: the output is not an ELF64 file");

    TEST_STEP("Control: the same check must reject a host binary");
    if (tsapi_mde_exists(&session, host.ptr))
    {
        CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                              "readelf -h '%s' | grep -q 'Machine:.*RISC-V'",
                              host.ptr));
        if (tsapi_mde_sh_ok(&sh))
            TEST_VERDICT("H1 check is blind: a host binary passed as "
                         "RISC-V");
    }
    else
    {
        RING("no host demo binary for the control");
    }

    TEST_ARTIFACT("H1 settled: " RV_BIN " is a 64-bit RISC-V ELF");
    TEST_ARTIFACT("readelf -h:\n%s", te_string_value(&elf));

    TEST_SUCCESS;

cleanup:

    te_string_free(&dir);
    te_string_free(&bin);
    te_string_free(&src);
    te_string_free(&host);
    te_string_free(&elf);
    tsapi_mde_sh_result_free(&sh);
    tsapi_mde_dut_free(&dut);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
