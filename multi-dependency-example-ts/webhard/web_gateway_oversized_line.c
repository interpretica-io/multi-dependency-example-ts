/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */
/** @file
 * @brief Web hardening Group
 *
 * Settles H1: send a request line of 1 MiB with no newline to the gateway.
 * It must close the connection or answer 414 or 400 within 5 s, and still
 * answer a valid request afterwards. The same check against a listener
 * that never answers is the known-bad control and must fail.
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "webhard/web_gateway_oversized_line"

#include "webhard_common.h"

#define LINE_BYTES  (1024 * 1024)
#define LIMIT_MS    5000

/** Send the endless line to a port; fill the reply; judge it. */
static bool
oversized_ok(tsapi_mde_session *session, unsigned int port, size_t *sent,
             wh_reply *r)
{
    double t0 = tsapi_mde_now();
    int    s;

    memset(r, 0, sizeof(*r));
    *sent = 0;
    s = wh_connect(session, port);
    if (s < 0)
        return false;
    r->connected = true;
    wh_send_endless_line(session, s, LINE_BYTES, LIMIT_MS, sent, r);
    if (!r->closed)
        wh_read(session, s, LIMIT_MS - (tsapi_mde_now() - t0) * 1000.0, r);
    r->status = wh_status(r);
    r->elapsed_s = tsapi_mde_now() - t0;
    wh_close(session, s);

    if (r->status != 0)
        return r->status == 414 || r->status == 400;
    return r->closed && r->elapsed_s <= LIMIT_MS / 1000.0 + 0.5;
}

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
    size_t            sent = 0;
    char              why[96];
    int               lsn = -1;
    unsigned int      lport = 0;
    bool              good;

    TEST_START;
    tsapi_mde_report_init(&report);
    report_up = true;

    TEST_STEP("Open a session on the Delta agent and locate the example");
    WH_OPEN(session, "wh_oversized", dut, session_up);
    if (!tsapi_mde_web_built(&session, &dut))
        TEST_SKIP("The web tier binaries are not built");

    TEST_STEP("Known-bad control: a listener that never answers must fail "
              "the check");
    lsn = wh_listener(&session, &lport);
    if (lsn < 0)
        TEST_FAIL("Cannot open the control listener on the agent");
    if (oversized_ok(&session, lport, &sent, &r))
        TEST_VERDICT("H1 control-broken: a silent listener passed the "
                     "oversized line check");
    RING("webhard H1 control: %zu bytes sent, status %d, closed %d", sent,
         r.status, r.closed);

    TEST_STEP("Start the web tier as jobs on the Delta agent");
    web_up = true;
    CHECK_RC(tsapi_mde_web_start(&session, &dut, &web));

    TEST_STEP("Send a request line of 1 MiB without a newline to the "
              "gateway");
    good = oversized_ok(&session, web.svc[WH_GW].port, &sent, &r);
    TEST_ARTIFACT("H1 oversized line: %zu byte(s) sent, response status %d, "
                  "connection closed %s, %.2f s", sent, r.status,
                  r.closed ? "yes" : "no", r.elapsed_s);
    if (!good)
    {
        WH_FINDING(&report, "web.oversized-line", "gateway-rs",
                   "not closed and no 414/400 within 5 s");
        TEST_VERDICT("H1 gateway-accepts-oversized-line: no close and no "
                     "414 or 400 within 5 s");
    }

    TEST_STEP("The gateway and service-go must still answer a valid request");
    if (!wh_survive(&session, &web, &report, "after the oversized line", why,
                    sizeof(why)))
        TEST_VERDICT("H1 service-down-after-oversized-line: %s", why);

    TEST_SUCCESS;

cleanup:

    wh_close(&session, lsn);
    if (web_up)
        tsapi_mde_web_stop(&web);
    if (report_up)
        tsapi_mde_report_free(&report);
    tsapi_mde_dut_free(&dut);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
