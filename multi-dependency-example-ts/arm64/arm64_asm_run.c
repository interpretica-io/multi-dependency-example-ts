/** @file
 * @brief arm64 Group
 *
 * Settles H2: the arm64 example runs under qemu-aarch64, prints the exact
 * line and exits 0. The control compares the output with a wrong line and
 * the check must reject it.
 *
 * Copyright (C) 2026 midair <midair@localhost>
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "arm64/arm64_asm_run"

#include "te_config.h"

#include <stdio.h>
#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_mde.h"
#include "arm64_common.h"

#define A64_RUN_WORK    "/tmp/mde-arm64-run"

int
main(int argc, char **argv)
{
    tsapi_mde_session   session;
    bool                session_up = false;
    tsapi_mde_dut       dut;
    tsapi_mde_sh_result sh = TSAPI_MDE_SH_RESULT_INIT;
    te_string           src = TE_STRING_INIT;
    te_string           qemu = TE_STRING_INIT;
    char                flat[512];

    TEST_START;

    memset(&dut, 0, sizeof(dut));

    TEST_STEP("Locate the example under test");
    TSAPI_MDE_OPEN_OR_SKIP(session, "a64_run", dut, session_up);

    TEST_STEP("Check the emulator and the cross tools");
    CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                          "command -v qemu-aarch64 || "
                          "command -v qemu-aarch64-static"));
    if (!tsapi_mde_sh_ok(&sh))
        TEST_SKIP("H2: no qemu-aarch64 on the agent");
    rv_flatten(te_string_value(&sh.out), flat, sizeof(flat));
    te_string_append(&qemu, "%s", flat);
    if (!tsapi_mde_have(&session, "aarch64-linux-gnu-as") ||
        !tsapi_mde_have(&session, "aarch64-linux-gnu-ld"))
        TEST_SKIP("H2: no aarch64-linux-gnu-as or -ld on the agent");
    if (!a64_source(&session, dut.root, &src))
        TEST_VERDICT("H2 failed: no arm64 assembly source in the project "
                     "or in the suite");

    TEST_STEP("Assemble and link");
    CHECK_RC(tsapi_mde_sh(&session, 120000, &sh,
                          "rm -rf " A64_RUN_WORK " && mkdir -p " A64_RUN_WORK
                          " && aarch64-linux-gnu-as -o " A64_RUN_WORK
                          "/hello.o '%s' 2>&1 && aarch64-linux-gnu-ld -o "
                          A64_RUN_WORK "/hello " A64_RUN_WORK "/hello.o "
                          "2>&1", src.ptr));
    if (!tsapi_mde_sh_ok(&sh))
    {
        RING("build output: %s", rv_tail(te_string_value(&sh.out), 1500));
        TEST_VERDICT("H2 failed: the arm64 example does not assemble and "
                     "link");
    }

    TEST_STEP("Run under the emulator");
    CHECK_RC(tsapi_mde_sh(&session, 60000, &sh, "'%s' " A64_RUN_WORK
                          "/hello", qemu.ptr));
    rv_flatten(te_string_value(&sh.out), flat, sizeof(flat));
    RING("stdout: %s; stderr: %s", flat,
         rv_tail(te_string_value(&sh.err), 300));
    if (!sh.started)
        TEST_VERDICT("H2 failed: the emulator did not start");
    if (!tsapi_mde_sh_ok(&sh))
        TEST_VERDICT("H2 failed: the arm64 example does not exit 0 under "
                     "qemu-aarch64");
    if (!a64_line_ok(te_string_value(&sh.out), A64_EXPECT))
        TEST_VERDICT("H2 failed: the arm64 example prints the wrong text");

    TEST_STEP("Control: a wrong expected line must fail the check");
    if (a64_line_ok(te_string_value(&sh.out), A64_EXPECT " (wrong)"))
        TEST_VERDICT("H2 check is blind: a wrong line was accepted");

    TEST_ARTIFACT("H2 settled: the arm64 example prints its line and "
                  "exits 0");
    TEST_ARTIFACT("stdout: %s", flat);

    TEST_SUCCESS;

cleanup:

    if (session_up)
    {
        tsapi_mde_sh_result rm = TSAPI_MDE_SH_RESULT_INIT;

        tsapi_mde_sh(&session, 60000, &rm, "rm -rf " A64_RUN_WORK);
        tsapi_mde_sh_result_free(&rm);
    }
    te_string_free(&src);
    te_string_free(&qemu);
    tsapi_mde_sh_result_free(&sh);
    tsapi_mde_dut_free(&dut);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
