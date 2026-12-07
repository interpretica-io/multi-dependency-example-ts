/** @file
 * @brief arm64 Group
 *
 * Settles H2: the binary built from the project's src/arm64 source runs
 * under qemu-aarch64 (as a tapi_job), writes the string the source holds
 * in its .ascii or .asciz line and exits 0. The control is a binary that
 * exits 1; it must fail the same check.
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
    const char         *root = NULL;
    tsapi_mde_sh_result sh = TSAPI_MDE_SH_RESULT_INIT;
    te_string           src = TE_STRING_INIT;
    te_string           checked = TE_STRING_INIT;
    te_string           qemu = TE_STRING_INIT;
    char                flat[512];
    char                expect[256];

    TEST_START;

    TEST_STEP("Locate the example under test");
    A64_ROOT_OR_FAIL(root, "H2");
    CHECK_RC(tsapi_mde_session_init(&session, "a64_run"));
    session_up = true;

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
    if (!a64_source(&session, root, &src, &checked))
        TEST_VERDICT(A64_MISSING " (H2): %s", checked.ptr);
    if (!a64_expected(&session, src.ptr, expect, sizeof(expect)))
        TEST_VERDICT("H2 failed: no .ascii or .asciz string in the source");

    TEST_STEP("Assemble and link the project source");
    CHECK_RC(tsapi_mde_sh(&session, 120000, &sh,
                          "rm -rf " A64_RUN_WORK " && mkdir -p " A64_RUN_WORK
                          " && aarch64-linux-gnu-as -o " A64_RUN_WORK
                          "/hello.o '%s' 2>&1 && aarch64-linux-gnu-ld -o "
                          A64_RUN_WORK "/hello " A64_RUN_WORK "/hello.o "
                          "2>&1", src.ptr));
    if (!tsapi_mde_sh_ok(&sh))
    {
        RING("build output: %s", rv_tail(te_string_value(&sh.out), 1500));
        TEST_VERDICT("H2 failed: the project's arm64 source does not "
                     "assemble and link");
    }

    TEST_STEP("Control: a binary that exits 1 must fail the check");
    CHECK_RC(tsapi_mde_sh(&session, 120000, &sh,
                          "printf '.globl _start\\n_start:\\n mov x0, #1\\n"
                          " mov x8, #93\\n svc #0\\n' > " A64_RUN_WORK
                          "/ctl.s && aarch64-linux-gnu-as -o " A64_RUN_WORK
                          "/ctl.o " A64_RUN_WORK "/ctl.s && "
                          "aarch64-linux-gnu-ld -o " A64_RUN_WORK "/ctl "
                          A64_RUN_WORK "/ctl.o 2>&1"));
    if (!tsapi_mde_sh_ok(&sh))
        TEST_FAIL("Cannot build the exit-1 control binary");
    CHECK_RC(tsapi_mde_sh(&session, 60000, &sh, "'%s' " A64_RUN_WORK "/ctl",
                          qemu.ptr));
    if (!sh.started || sh.status.type != TAPI_JOB_STATUS_EXITED)
        TEST_FAIL("The control binary did not run to its exit");
    if (sh.status.value != 1)
        TEST_FAIL("The control binary exit code is %d, not 1",
                  (int)sh.status.value);
    if (a64_run_ok(&sh, expect))
        TEST_VERDICT("H2 check is blind: a binary that exits 1 passed");

    TEST_STEP("Run the project's binary under the emulator");
    CHECK_RC(tsapi_mde_sh(&session, 60000, &sh, "'%s' " A64_RUN_WORK
                          "/hello", qemu.ptr));
    rv_flatten(te_string_value(&sh.out), flat, sizeof(flat));
    if (!sh.started)
        TEST_VERDICT("H2 failed: the emulator did not start");
    if (!a64_run_ok(&sh, expect))
    {
        RING("stderr: %s", rv_tail(te_string_value(&sh.err), 300));
        TEST_VERDICT("H2 failed: the arm64 binary printed '%s' and exited "
                     "with type %d code %d, expected '%s' and code 0", flat,
                     (int)sh.status.type, (int)sh.status.value, expect);
    }

    TEST_ARTIFACT("H2 source: %s", src.ptr);
    TEST_ARTIFACT("H2 found: stdout '%s' equals the string of the source, "
                  "exit code %d; the exit-1 control is rejected", flat,
                  (int)sh.status.value);

    TEST_SUCCESS;

cleanup:

    if (session_up)
    {
        tsapi_mde_sh_result rm = TSAPI_MDE_SH_RESULT_INIT;

        tsapi_mde_sh(&session, 60000, &rm, "rm -rf " A64_RUN_WORK);
        tsapi_mde_sh_result_free(&rm);
    }
    te_string_free(&src);
    te_string_free(&checked);
    te_string_free(&qemu);
    tsapi_mde_sh_result_free(&sh);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
