/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */
/** @file
 * @brief Web hardening Group
 *
 * Group prologue: check that the Delta agent can open a session and that
 * the example is located. Nothing is installed here: the tools are put in
 * place by scripts/midair-setup.sh.
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "webhard/prologue"

#include "webhard_common.h"

int
main(int argc, char **argv)
{
    tsapi_mde_session session;
    bool              session_up = false;
    tsapi_mde_dut     dut = { .root = NULL };
    te_errno          rc;

    TEST_START;

    TEST_STEP("Open a session on the Delta agent");
    CHECK_RC(tsapi_mde_session_init_ta(&session, TSAPI_MDE_TA_DELTA,
                                       "wh_prologue"));
    session_up = true;

    TEST_STEP("Locate the example");
    rc = tsapi_mde_dut_open(&session, &dut);
    if (rc != 0)
        TEST_ARTIFACT("The example is not built here: the tests skip");
    else
    {
        TEST_ARTIFACT("Example under test: %s", dut.root);
        TEST_ARTIFACT("Web tier binaries: %s",
                      tsapi_mde_web_built(&session, &dut) ? "built" :
                      "missing");
    }

    TEST_SUCCESS;

cleanup:

    tsapi_mde_dut_free(&dut);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
