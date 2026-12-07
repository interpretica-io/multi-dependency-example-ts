/** @file
 * @brief arm64 Group
 *
 * Settles H1: the project's src/arm64 source assembles and links with
 * aarch64-linux-gnu-as and -ld into an ELF whose e_machine is 0xB7. The
 * control feeds an x86_64 ELF (/bin/true) to the same check, which must
 * reject it.
 *
 * Copyright (C) 2026 midair <midair@localhost>
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "arm64/arm64_asm_build"

#include "te_config.h"

#include <stdio.h>
#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_mde.h"
#include "arm64_common.h"

int
main(int argc, char **argv)
{
    tsapi_mde_session   session;
    bool                session_up = false;
    const char         *root = NULL;
    tsapi_mde_sh_result sh = TSAPI_MDE_SH_RESULT_INIT;
    te_string           src = TE_STRING_INIT;
    te_string           checked = TE_STRING_INIT;
    unsigned int        machine = 0;

    TEST_START;

    TEST_STEP("Locate the example under test");
    A64_ROOT_OR_FAIL(root, "H1");
    CHECK_RC(tsapi_mde_session_init(&session, "a64_build"));
    session_up = true;

    TEST_STEP("Check the cross tools");
    if (!tsapi_mde_have(&session, "aarch64-linux-gnu-as") ||
        !tsapi_mde_have(&session, "aarch64-linux-gnu-ld"))
        TEST_SKIP("H1: no aarch64-linux-gnu-as or -ld on the agent");
    if (!a64_source(&session, root, &src, &checked))
        TEST_VERDICT(A64_MISSING " (H1): %s", checked.ptr);

    TEST_STEP("Assemble and link");
    CHECK_RC(tsapi_mde_sh(&session, 120000, &sh,
                          "rm -rf " A64_WORK " && mkdir -p " A64_WORK
                          " && aarch64-linux-gnu-as -o " A64_WORK
                          "/hello.o '%s' 2>&1 && aarch64-linux-gnu-ld -o "
                          A64_WORK "/hello " A64_WORK "/hello.o 2>&1",
                          src.ptr));
    if (!tsapi_mde_sh_ok(&sh))
    {
        RING("build output: %s", rv_tail(te_string_value(&sh.out), 1500));
        TEST_VERDICT("H1 failed: the arm64 example does not assemble and "
                     "link");
    }

    TEST_STEP("Read the ELF header");
    if (!a64_machine(&session, A64_WORK "/hello", &machine))
        TEST_VERDICT("H1 failed: the output has no little endian ELF64 "
                     "header");
    RING("e_machine=0x%X", machine);
    if (machine != A64_MACHINE)
        TEST_VERDICT("H1 failed: e_machine of the output is not 0xB7");

    TEST_STEP("Control: an x86_64 ELF must fail the same check");
    if (!tsapi_mde_exists(&session, "/bin/true"))
        TEST_FAIL("The control file /bin/true is missing");
    if (a64_is_aarch64(&session, "/bin/true"))
        TEST_VERDICT("H1 check is blind: an x86_64 ELF passes as AArch64");

    TEST_ARTIFACT("H1 source: %s", src.ptr);
    TEST_ARTIFACT("H1 found: the project's arm64 source links to an ELF "
                  "with e_machine 0xB7; the x86_64 control is rejected");

    TEST_SUCCESS;

cleanup:

    if (session_up)
    {
        tsapi_mde_sh_result rm = TSAPI_MDE_SH_RESULT_INIT;

        tsapi_mde_sh(&session, 60000, &rm, "rm -rf " A64_WORK);
        tsapi_mde_sh_result_free(&rm);
    }
    te_string_free(&src);
    te_string_free(&checked);
    tsapi_mde_sh_result_free(&sh);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
