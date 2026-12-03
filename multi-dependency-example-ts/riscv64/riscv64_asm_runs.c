/** @file
 * @brief riscv64 Group
 *
 * Settles H2: the riscv64 example prints its fixed line and exits 0 under
 * qemu-riscv64. The control runs an x86_64 binary under the same emulator,
 * which must fail.
 *
 * Copyright (C) 2026 midair <midair@localhost>
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "riscv64/riscv64_asm_runs"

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
    te_string           host = TE_STRING_INIT;
    te_string           qemu = TE_STRING_INIT;
    te_string           stdout_copy = TE_STRING_INIT;
    char                flat[512];

    TEST_START;

    memset(&dut, 0, sizeof(dut));

    TEST_STEP("Locate the example under test");
    TSAPI_MDE_OPEN_OR_SKIP(session, "rv_runs", dut, session_up);
    te_string_append(&dir, "%s/" RV_DIR, dut.root);
    te_string_append(&bin, "%s/" RV_BIN, dut.root);
    te_string_append(&host, "%s/cpp-demo", dut.bin);

    TEST_STEP("Probe for the user-mode emulator");
    CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                          "command -v qemu-riscv64 || "
                          "command -v qemu-riscv64-static"));
    if (!tsapi_mde_sh_ok(&sh))
        TEST_SKIP("H2: no qemu-riscv64 on the agent");
    rv_flatten(te_string_value(&sh.out), flat, sizeof(flat));
    te_string_append(&qemu, "%s", flat);

    TEST_STEP("Get the riscv64 binary");
    if (!tsapi_mde_exists(&session, bin.ptr))
    {
        CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                              "command -v riscv64-linux-gnu-as && "
                              "command -v riscv64-linux-gnu-ld"));
        if (!tsapi_mde_sh_ok(&sh))
            TEST_SKIP("H2: no riscv64 binary and no riscv64 toolchain "
                      "to build it");
        if (!tsapi_mde_exists(&session, dir.ptr))
            TEST_VERDICT("H2 failed: the project has no riscv64 "
                         "assembly example (" RV_DIR ")");
        CHECK_RC(tsapi_mde_sh(&session, 300000, &sh,
                              "make -C '%s' all 2>&1 | tail -n 10",
                              dir.ptr));
        if (!tsapi_mde_exists(&session, bin.ptr))
            TEST_VERDICT("H2 failed: no riscv64 binary to run (" RV_BIN
                         ")");
    }

    TEST_STEP("Run the binary under the emulator");
    CHECK_RC(tsapi_mde_sh(&session, 60000, &sh, "'%s' '%s'", qemu.ptr,
                          bin.ptr));
    rv_flatten(te_string_value(&sh.out), flat, sizeof(flat));
    te_string_append(&stdout_copy, "%s", flat);
    RING("stdout: %s; stderr: %s", flat,
         rv_tail(te_string_value(&sh.err), 300));
    if (!sh.started)
        TEST_VERDICT("H2 failed: the emulator did not start");
    if (!tsapi_mde_sh_ok(&sh))
        TEST_VERDICT("H2 failed: the riscv64 example does not exit 0 "
                     "under qemu-riscv64");
    if (strcmp(flat, RV_EXPECT) != 0)
        TEST_VERDICT("H2 failed: the riscv64 example prints the wrong "
                     "text");

    TEST_STEP("Control: an x86_64 binary must fail under the emulator");
    if (!tsapi_mde_exists(&session, host.ptr))
    {
        RING("no host demo binary for the control");
    }
    else
    {
        CHECK_RC(tsapi_mde_sh(&session, 60000, &sh,
                              "cp '%s' /tmp/mde-riscv64-x86 && "
                              "'%s' /tmp/mde-riscv64-x86 1 1; r=$?; "
                              "rm -f /tmp/mde-riscv64-x86; exit $r",
                              host.ptr, qemu.ptr));
        rv_flatten(te_string_value(&sh.out), flat, sizeof(flat));
        if (tsapi_mde_sh_ok(&sh) || strstr(flat, RV_EXPECT) != NULL)
            TEST_VERDICT("H2 check is blind: an x86_64 binary ran "
                         "under qemu-riscv64");
    }

    TEST_ARTIFACT("H2 settled: " RV_BIN " prints its line and exits 0");
    TEST_ARTIFACT("stdout: %s", te_string_value(&stdout_copy));

    TEST_SUCCESS;

cleanup:

    te_string_free(&dir);
    te_string_free(&bin);
    te_string_free(&host);
    te_string_free(&qemu);
    te_string_free(&stdout_copy);
    tsapi_mde_sh_result_free(&sh);
    tsapi_mde_dut_free(&dut);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
