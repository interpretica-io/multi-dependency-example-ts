/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */
/** @file
 * @brief Web hardening Group
 *
 * Settles H4: a valid GET with hops=2 on the gateway and on service-go
 * gets a well-formed HTTP answer (200 or the documented upstream status)
 * within 2 s and no process dies. It runs once before and once after each
 * hardening test. The same check against a closed port is the known-bad
 * control and must fail.
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "webhard/web_valid_request_control"

#include "webhard_common.h"

int
main(int argc, char **argv)
{
    tsapi_mde_session session;
    bool              session_up = false;
    tsapi_mde_dut     dut = { .root = NULL };
    tsapi_mde_report  report;
    bool              report_up = false;
    tsapi_mde_web     web;
    bool              web_up = false;
    wh_reply          r;
    const char       *after;
    char              why[96];
    char              when[96];

    TEST_START;
    tsapi_mde_report_init(&report);
    report_up = true;

    TEST_STEP("Parse test parameters");
    TEST_GET_STRING_PARAM(after);
    snprintf(when, sizeof(when), "after %s", after);

    TEST_STEP("Open a session on the Delta agent and locate the example");
    WH_OPEN(session, "wh_valid", dut, session_up);
    if (!tsapi_mde_web_built(&session, &dut))
        TEST_SKIP("The web tier binaries are not built");

    TEST_STEP("Known-bad control: a port nothing listens on must give no "
              "normal answer");
    wh_get_ring(&session, 1, "2", 2000, &r);
    if (r.connected && wh_status_normal(r.status))
        TEST_VERDICT("H4 control-broken: a closed port gave a normal "
                     "answer");

    TEST_STEP("Start the web tier as jobs on the Delta agent");
    web_up = true;
    CHECK_RC(tsapi_mde_web_start(&session, &dut, &web));

    TEST_STEP("Valid GET with hops=2 on the gateway and on service-go");
    if (!wh_survive(&session, &web, &report, when, why, sizeof(why)))
        TEST_VERDICT("H4 valid-request-not-served: %s", why);
    TEST_ARTIFACT("H4 valid request %s: the gateway and service-go answered "
                  "within 2 s and run", when);

    TEST_SUCCESS;

cleanup:

    if (web_up)
        tsapi_mde_web_stop(&web);
    if (report_up)
        tsapi_mde_report_free(&report);
    tsapi_mde_dut_free(&dut);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
