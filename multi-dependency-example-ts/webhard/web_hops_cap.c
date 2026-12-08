/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */
/** @file
 * @brief Web hardening Group
 *
 * Settles H2: GET with hops=2000000000 and hops=-1 on the gateway and on
 * service-go. Each must answer within 5 s with 400 or with a clamped
 * result whose hop count is at most 6, and the process must live. The
 * judging is first tried on planted answers (known-bad control).
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "webhard/web_hops_cap"

#include "webhard_common.h"

#define ANSWER_S    5.0

/** Whether an answer is acceptable; @p why says what is wrong if not. */
static bool
hops_answer_ok(const wh_reply *r, const char **why)
{
    unsigned int steps;
    long         hops;

    if (!r->connected || r->status == 0)
    {
        *why = "no answer";
        return false;
    }
    if (r->elapsed_s > ANSWER_S)
    {
        *why = "late answer";
        return false;
    }
    if (r->status == 400)
        return true;
    if (r->status != 200)
    {
        *why = "unexpected status";
        return false;
    }
    hops = wh_body_hops(r->buf, &steps);
    if (hops > WH_MAX_HOPS || steps > WH_MAX_HOPS + 1)
    {
        *why = "hop count above the maximum";
        return false;
    }
    return true;
}

int
main(int argc, char **argv)
{
    static const char *const hops_text[] = { "2000000000", "-1" };
    static const unsigned int svc_idx[] = { WH_GW, WH_GO };
    tsapi_mde_session session;
    bool              session_up = false;
    tsapi_mde_dut     dut = { .root = NULL };
    tsapi_mde_report  report;
    bool              report_up = false;
    tsapi_mde_web     web;
    bool              web_up = false;
    wh_reply          r;
    const char       *why = "";
    char              bad[160] = "";
    char              why2[96];
    unsigned int      i;
    unsigned int      k;

    TEST_START;
    tsapi_mde_report_init(&report);
    report_up = true;

    TEST_STEP("Known-bad control: planted answers above the maximum, late "
              "or missing must be refused");
    memset(&r, 0, sizeof(r));
    r.connected = true;
    r.status = 200;
    r.elapsed_s = 0.1;
    snprintf(r.buf, sizeof(r.buf), "[gateway-rs] hops=9 1.0 -> 2.0\nvalue=2\n");
    if (hops_answer_ok(&r, &why))
        TEST_VERDICT("H2 control-broken: a hop count of 9 was accepted");
    r.elapsed_s = 9.0;
    snprintf(r.buf, sizeof(r.buf), "[gateway-rs] hops=2 1.0 -> 2.0\nvalue=2\n");
    if (hops_answer_ok(&r, &why))
        TEST_VERDICT("H2 control-broken: a late answer was accepted");
    r.connected = false;
    r.status = 0;
    r.elapsed_s = 0.1;
    if (hops_answer_ok(&r, &why))
        TEST_VERDICT("H2 control-broken: a missing answer was accepted");

    TEST_STEP("Open a session on the Delta agent and locate the example");
    WH_OPEN(session, "wh_hops", dut, session_up);
    if (!tsapi_mde_web_built(&session, &dut))
        TEST_SKIP("The web tier binaries are not built");

    TEST_STEP("Start the web tier as jobs on the Delta agent");
    web_up = true;
    CHECK_RC(tsapi_mde_web_start(&session, &dut, &web));

    for (i = 0; i < TE_ARRAY_LEN(svc_idx); i++)
    {
        for (k = 0; k < TE_ARRAY_LEN(hops_text); k++)
        {
            const char *name = web.svc[svc_idx[i]].name;
            bool        ok;

            TEST_STEP("hops=%s against %s", hops_text[k], name);
            wh_get_ring(&session, web.svc[svc_idx[i]].port, hops_text[k],
                        (ANSWER_S + 1) * 1000, &r);
            ok = hops_answer_ok(&r, &why);
            if (!wh_alive(&web, svc_idx[i]))
            {
                ok = false;
                why = "process died";
            }
            TEST_ARTIFACT("H2 %s hops=%s: status %d in %.3f s, %s", name,
                          hops_text[k], r.status, r.elapsed_s,
                          ok ? "within the cap" : why);
            if (!ok)
            {
                WH_FINDING(&report, "web.hops-uncapped", name, "%s", why);
                if (bad[0] == '\0')
                    snprintf(bad, sizeof(bad), "%s: %s", name, why);
            }
        }
    }

    if (bad[0] != '\0')
        TEST_VERDICT("H2 hops-not-capped: %s", bad);

    TEST_STEP("The gateway and service-go must still answer a valid request");
    if (!wh_survive(&session, &web, &report, "after the large hops", why2,
                    sizeof(why2)))
        TEST_VERDICT("H2 service-down-after-hops: %s", why2);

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
