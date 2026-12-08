/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */
/** @file
 * @brief Web hardening Group
 *
 * Settles H1: open 200 connections to the gateway that send nothing, wait
 * 10 s, count the ones still open and check that a new valid request is
 * answered within 2 s. The same count against a listener that never
 * closes is the known-bad control and must show the connections open.
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "webhard/web_gateway_idle_connections"

#include "webhard_common.h"

#define N_IDLE  200

/**
 * Open N_IDLE silent connections, wait @p wait_s, close nothing; return
 * how many are still open (or -1 when they cannot be made).
 */
static int
idle_open_count(tsapi_mde_session *session, unsigned int port, int wait_s,
                int *fds)
{
    unsigned int i;
    unsigned int made = 0;
    unsigned int closed;

    for (i = 0; i < N_IDLE; i++)
        fds[i] = -1;
    for (i = 0; i < N_IDLE; i++)
    {
        fds[i] = wh_connect(session, port);
        if (fds[i] < 0)
            break;
        made++;
    }
    if (made < N_IDLE)
        return -1;
    SLEEP(wait_s);
    closed = wh_count_closed(session, fds, N_IDLE);
    return (int)(N_IDLE - closed);
}

static void
close_all(tsapi_mde_session *session, int *fds)
{
    unsigned int i;

    for (i = 0; i < N_IDLE; i++)
    {
        wh_close(session, fds[i]);
        fds[i] = -1;
    }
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
    int               fds[N_IDLE];
    int               lsn = -1;
    unsigned int      lport = 0;
    int               open_n;
    char              why[96];
    unsigned int      i;

    TEST_START;
    tsapi_mde_report_init(&report);
    report_up = true;
    for (i = 0; i < N_IDLE; i++)
        fds[i] = -1;

    TEST_STEP("Open a session on the Delta agent and locate the example");
    WH_OPEN(session, "wh_idle", dut, session_up);
    if (!tsapi_mde_web_built(&session, &dut))
        TEST_SKIP("The web tier binaries are not built");

    TEST_STEP("Known-bad control: a listener that never closes must show "
              "the idle connections open");
    lsn = wh_listener(&session, &lport);
    if (lsn < 0)
        TEST_FAIL("Cannot open the control listener on the agent");
    open_n = idle_open_count(&session, lport, 2, fds);
    close_all(&session, fds);
    if (open_n != N_IDLE)
        TEST_VERDICT("H1 control-broken: the never-closing listener did not "
                     "show every idle connection open");
    TEST_ARTIFACT("H1 control: %d of %d idle connections open on the "
                  "never-closing listener", open_n, N_IDLE);

    TEST_STEP("Start the web tier as jobs on the Delta agent");
    web_up = true;
    CHECK_RC(tsapi_mde_web_start(&session, &dut, &web));

    TEST_STEP("Open %d silent connections to the gateway and wait 10 s",
              N_IDLE);
    open_n = idle_open_count(&session, web.svc[WH_GW].port, 10, fds);
    if (open_n < 0)
        TEST_VERDICT("H1 cannot-open-idle-connections: the gateway refused "
                     "some of the connections");

    TEST_STEP("A new valid request while the connections are held");
    wh_get_ring(&session, web.svc[WH_GW].port, "2", 5000, &r);
    TEST_ARTIFACT("H1 idle connections: %d of %d still open after 10 s, new "
                  "request status %d in %.2f s", open_n, N_IDLE, r.status,
                  r.elapsed_s);
    close_all(&session, fds);

    if (!r.connected || !wh_status_normal(r.status) || r.elapsed_s > 2.0)
    {
        WH_FINDING(&report, "web.idle-hang", "gateway-rs",
                   "a new request got no answer within 2 s");
        TEST_VERDICT("H1 gateway-hangs-with-idle-connections: a new request "
                     "got no answer within 2 s");
    }
    if (open_n > 0)
    {
        WH_FINDING(&report, "web.idle-open", "gateway-rs",
                   "idle connections stay open");
        TEST_VERDICT("H1 gateway-keeps-idle-connections-open: silent "
                     "connections were not closed after 10 s");
    }

    TEST_STEP("The gateway and service-go must still answer a valid request");
    if (!wh_survive(&session, &web, &report, "after the idle connections",
                    why, sizeof(why)))
        TEST_VERDICT("H1 service-down-after-idle-connections: %s", why);

    TEST_SUCCESS;

cleanup:

    close_all(&session, fds);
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
