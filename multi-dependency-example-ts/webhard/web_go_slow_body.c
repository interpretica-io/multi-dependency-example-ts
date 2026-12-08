/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */
/** @file
 * @brief Web hardening Group
 *
 * Settles H3: send service-go complete headers with Content-Length 100,
 * one byte of the body, then stall. The server must close the connection
 * within 15 s. The same check against a listener that never closes, with
 * a shorter wait, is the known-bad control and must see it open.
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "webhard/web_go_slow_body"

#include "webhard_common.h"

/**
 * Send the headers and one body byte, then watch the connection.
 *
 * @return @c true if the peer closed it within @p limit_ms.
 */
static bool
slow_body_closed(tsapi_mde_session *session, unsigned int port,
                 double limit_ms, wh_reply *r)
{
    static const char req[] =
        "POST /ring?value=1&hops=0 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 100\r\n\r\nx";
    double t0 = tsapi_mde_now();
    int    s;

    memset(r, 0, sizeof(*r));
    s = wh_connect(session, port);
    if (s < 0)
        return false;
    r->connected = true;
    RPC_AWAIT_ERROR(session->pco);
    if (rpc_send(session->pco, s, req, sizeof(req) - 1, RPC_MSG_NOSIGNAL) > 0)
        r->nbytes = sizeof(req) - 1;
    wh_read(session, s, limit_ms, r);
    r->status = wh_status(r);
    r->elapsed_s = tsapi_mde_now() - t0;
    wh_close(session, s);
    return r->closed;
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
    int               lsn = -1;
    unsigned int      lport = 0;
    char              why[96];

    TEST_START;
    tsapi_mde_report_init(&report);
    report_up = true;

    TEST_STEP("Open a session on the Delta agent and locate the example");
    WH_OPEN(session, "wh_slow_body", dut, session_up);
    if (!tsapi_mde_web_built(&session, &dut))
        TEST_SKIP("The web tier binaries are not built");

    TEST_STEP("Known-bad control: a listener that never closes must be seen "
              "open");
    lsn = wh_listener(&session, &lport);
    if (lsn < 0)
        TEST_FAIL("Cannot open the control listener on the agent");
    if (slow_body_closed(&session, lport, 3000, &r))
        TEST_VERDICT("H3 control-broken: a never-closing listener was seen "
                     "closed");

    TEST_STEP("Start the web tier as jobs on the Delta agent");
    web_up = true;
    CHECK_RC(tsapi_mde_web_start(&session, &dut, &web));

    TEST_STEP("Send headers, one body byte of 100, then stall for up to 15 s");
    if (!slow_body_closed(&session, web.svc[WH_GO].port, 15000, &r))
    {
        TEST_ARTIFACT("H3 slow body: still open at %.2f s, status read %d",
                      r.elapsed_s, r.status);
        WH_FINDING(&report, "web.slow-body", "service-go",
                   "connection open after 15 s");
        TEST_VERDICT("H3 go-holds-stalled-body: the connection was still "
                     "open after 15 s");
    }
    TEST_ARTIFACT("H3 slow body: closed by the server after %.2f s, status "
                  "read %d", r.elapsed_s, r.status);

    TEST_STEP("The gateway and service-go must still answer a valid request");
    if (!wh_survive(&session, &web, &report, "after the slow body", why,
                    sizeof(why)))
        TEST_VERDICT("H3 service-down-after-slow-body: %s", why);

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
