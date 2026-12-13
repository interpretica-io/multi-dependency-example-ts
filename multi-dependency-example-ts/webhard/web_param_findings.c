/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */
/** @file
 * @brief Web hardening Group
 *
 * One test file, four cases chosen by the "scenario" parameter. The ports
 * come from web/contract/services.tab of the example under test. The
 * services are the ones that scripts/run.sh guess builds. Every case
 * records what it saw as artifacts and fails with a verdict that names
 * the hypothesis only when the service behaves as the hypothesis says.
 *
 *  - hops:         non-numeric-hops-accepted
 *  - value:        nan-inf-value-accepted
 *  - request_line: oversize-request-line-limit
 *  - startup:      gateway-startup-panic
 *
 * Each case first runs its known-bad control on planted data.
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "webhard/web_param_findings"

#include "webhard_common.h"
#include "tapi_http.h"

#define HTTP_MS     10000
#define N_CONN      300
#define IDLE_WAIT_S 7.0

/*
 * The case functions are not main(), so they cannot use the macros that jump
 * to main()'s cleanup label. They record the verdict or the skip text here
 * and return; main() then raises it with TEST_VERDICT or TEST_SKIP.
 */
static char verdict_msg[512];
static char skip_msg[256];

#define CASE_VERDICT(...)                                           \
    do {                                                            \
        snprintf(verdict_msg, sizeof(verdict_msg), __VA_ARGS__);    \
        return;                                                     \
    } while (0)

#define CASE_SKIP(...)                                              \
    do {                                                            \
        snprintf(skip_msg, sizeof(skip_msg), __VA_ARGS__);          \
        return;                                                     \
    } while (0)

/** The two services the parameter cases attack. */
static unsigned int ports[2];

/** Read the ports of the gateway and service-go from the contract. */
static bool
read_contract(tsapi_mde_session *session, const tsapi_mde_dut *dut)
{
    tsapi_mde_sh_result res = TSAPI_MDE_SH_RESULT_INIT;
    const char         *names[2] = { "gateway-rs", "service-go" };
    unsigned int        i;
    bool                ok = true;

    if (tsapi_mde_sh(session, 10000, &res, "cat '%s/web/contract/services.tab'",
                     dut->root) != 0 || !tsapi_mde_sh_ok(&res))
        ok = false;
    for (i = 0; ok && i < 2; i++)
    {
        const char *p = res.out.ptr;
        size_t      nlen = strlen(names[i]);
        bool        found = false;

        while (p != NULL && *p != '\0')
        {
            unsigned int port;

            if (strncmp(p, names[i], nlen) == 0 &&
                (p[nlen] == ' ' || p[nlen] == '\t') &&
                sscanf(p + nlen, " %u", &port) == 1 && port > 0 &&
                port < 65536)
            {
                ports[i] = port;
                found = true;
                break;
            }
            p = strchr(p, '\n');
            if (p != NULL)
                p++;
        }
        if (!found)
            ok = false;
    }
    tsapi_mde_sh_result_free(&res);
    return ok;
}

/** GET one URL with tapi_http; the status, 0 if there was no answer. */
static int
http_status(tsapi_mde_session *session, unsigned int port, const char *query)
{
    tapi_http_request_opt opt = tapi_http_request_default_opt;
    tapi_http_response    resp;
    te_string             url = TE_STRING_INIT;
    te_errno              rc;
    int                   status = 0;

    te_string_append(&url, "http://127.0.0.1:%u/ring?%s", port, query);
    opt.url = url.ptr;
    rc = tapi_http_request(session->factory, &opt, HTTP_MS, &resp);
    if (rc == 0)
    {
        status = resp.status;
        tapi_http_response_free(&resp);
    }
    else
        RING("webhard: request failed: %r", rc);
    te_string_free(&url);
    return status;
}

/**
 * Send each bad query to both services and compare with the wanted 400.
 *
 * @param what      Query parameter name.
 * @param fmt       Query with one %s for the bad text.
 * @param bad       Bad texts.
 * @param n_bad     Their number.
 * @param good      Control text that must give 200.
 * @param hyp       Hypothesis id.
 * @param check     Report check id.
 *
 * @return Number of accepted bad values; -1 if the control broke.
 */
static int
sweep_bad(tsapi_mde_session *session, tsapi_mde_report *report,
          const char *fmt, const char *const *bad, unsigned int n_bad,
          const char *good, const char *hyp, const char *check,
          char *who, size_t who_size)
{
    static const char *const names[2] = { "gateway-rs", "service-go" };
    char         q[160];
    unsigned int i, k;
    int          accepted = 0;

    who[0] = '\0';
    for (i = 0; i < 2; i++)
    {
        bool bad_here = false;
        int  st;

        snprintf(q, sizeof(q), fmt, good);
        st = http_status(session, ports[i], q);
        TEST_ARTIFACT("%s control %s %s: status %d", hyp, names[i], q, st);
        if (st != 200)
            return -1;
        for (k = 0; k < n_bad; k++)
        {
            snprintf(q, sizeof(q), fmt, bad[k]);
            st = http_status(session, ports[i], q);
            TEST_ARTIFACT("%s %s %s: status %d (wanted 400)", hyp,
                          names[i], q, st);
            if (st != 400)
            {
                accepted++;
                bad_here = true;
                tapi_cybersec_report_add(&report->cyber,
                                         TAPI_CYBERSEC_SEV_MEDIUM, check,
                                         names[i], "%s answered %d", q, st);
            }
        }
        if (bad_here)
        {
            if (who[0] != '\0')
                te_strlcat(who, " and ", who_size);
            te_strlcat(who, names[i], who_size);
        }
    }
    return accepted;
}

/** Judge a start-up run: true if it ended cleanly (no panic). */
static bool
startup_clean(int code, const char *err)
{
    if (strstr(err, "panicked at") != NULL)
        return false;
    return code != 0 && code != 124 && code != 101 && code != 134;
}

/** Bind a listener on a fixed port on the agent; -1 on failure. */
static int
bind_port(tsapi_mde_session *session, unsigned int port)
{
    struct sockaddr_in sa;
    int                s;

    wh_addr(&sa, port);
    RPC_AWAIT_ERROR(session->pco);
    s = rpc_socket(session->pco, RPC_PF_INET, RPC_SOCK_STREAM,
                   RPC_PROTO_DEF);
    if (s < 0)
        return -1;
    RPC_AWAIT_ERROR(session->pco);
    if (rpc_bind(session->pco, s, (const struct sockaddr *)&sa) < 0)
        goto fail;
    RPC_AWAIT_ERROR(session->pco);
    if (rpc_listen(session->pco, s, 8) < 0)
        goto fail;
    return s;

fail:
    wh_close(session, s);
    return -1;
}

/** Run a gateway binary for up to 5 s; its exit code and stderr tail. */
static bool
run_gateway(tsapi_mde_session *session, const tsapi_mde_dut *dut,
            const char *bin, int *code, char *err, size_t err_size)
{
    tsapi_mde_sh_result res = TSAPI_MDE_SH_RESULT_INIT;
    bool                ok;

    ok = tsapi_mde_sh(session, 20000, &res, "LD_LIBRARY_PATH='%s' "
                      "timeout 5 '%s'", dut->lib, bin) == 0 && res.started &&
         res.status.type == TAPI_JOB_STATUS_EXITED;
    *code = ok ? res.status.value : -1;
    snprintf(err, err_size, "%s", res.err.ptr != NULL ? res.err.ptr : "");
    tsapi_mde_sh_result_free(&res);
    return ok;
}

static void
case_hops_value(tsapi_mde_session *session, tsapi_mde_report *report,
                bool hops)
{
    static const char *const bad_hops[] = { "-1", "7", "abc", "99999999999" };
    static const char *const bad_val[] = { "NaN", "Inf", "-Inf", "1e400" };
    const char *hyp = hops ? "non-numeric-hops-accepted" :
                             "nan-inf-value-accepted";
    char        who[64];
    int         n;

    TEST_STEP("Send the bad values and the control to both services");
    n = hops ? sweep_bad(session, report, "value=1&hops=%s", bad_hops, 4,
                         "3", hyp, "web.bad-hops", who, sizeof(who)) :
               sweep_bad(session, report, "value=%s&hops=1", bad_val, 4,
                         "1.5", hyp, "web.bad-value", who, sizeof(who));
    if (n < 0)
        CASE_VERDICT("%s control-broken: a valid request did not give 200",
                     hyp);
    if (n > 0)
        CASE_VERDICT("%s confirmed: %s accepted a bad %s with a non-400 "
                     "answer", hyp, who, hops ? "hops" : "value");
    TEST_ARTIFACT("%s not confirmed: every bad value gave 400", hyp);
}

static void
case_request_line(tsapi_mde_session *session, tsapi_mde_report *report)
{
    const char  *hyp = "oversize-request-line-limit";
    static char  req[9000];
    wh_reply     r;
    int          fds[N_CONN];
    unsigned int i, made = 0;
    size_t       lens[2] = { 8192, 8193 };
    int          st[2];
    int          s, after;
    bool         bad = false;
    char         why[96] = "";

    TEST_STEP("Control: a normal short request gives a normal answer");
    wh_get_ring(session, ports[0], "2", 5000, &r);
    if (!wh_status_normal(r.status))
        CASE_VERDICT("%s control-broken: a short request got no normal "
                     "answer", hyp);

    TEST_STEP("Request lines of 8192 and 8193 bytes");
    for (i = 0; i < 2; i++)
    {
        size_t head;

        /* "GET /ring?p=AAA...A HTTP/1.1\r\n\r\n", the line is lens[i]. */
        memset(req, 0, sizeof(req));
        head = snprintf(req, sizeof(req), "GET /ring?p=");
        memset(req + head, 'A', lens[i] - head - 11);
        snprintf(req + lens[i] - 11, sizeof(req) - lens[i] + 11,
                 " HTTP/1.1\r\n\r\n");
        wh_exchange(session, ports[0], req, 5000, &r);
        st[i] = r.status;
        TEST_ARTIFACT("%s: a line of %zu bytes gave status %d", hyp,
                      lens[i], r.status);
    }
    if (st[1] != 414)
    {
        bad = true;
        snprintf(why, sizeof(why), "a line of 8193 bytes was not refused");
        tapi_cybersec_report_add(&report->cyber, TAPI_CYBERSEC_SEV_LOW,
                                 "web.line-limit", "gateway-rs",
                                 "8193 bytes gave %d", st[1]);
    }

    TEST_STEP("One idle socket must be closed in about 6 s");
    s = wh_connect(session, ports[0]);
    if (s < 0)
        CASE_VERDICT("%s: the gateway does not accept a connection", hyp);
    r.closed = false;
    r.len = 0;
    {
        double t0 = tsapi_mde_now();

        wh_read(session, s, IDLE_WAIT_S * 1000, &r);
        TEST_ARTIFACT("%s: idle socket %s after %.0f s", hyp,
                      r.closed ? "closed" : "still open",
                      tsapi_mde_now() - t0);
    }
    wh_close(session, s);
    if (!r.closed && !bad)
    {
        bad = true;
        snprintf(why, sizeof(why), "an idle socket stayed open");
        tapi_cybersec_report_add(&report->cyber, TAPI_CYBERSEC_SEV_LOW,
                                 "web.idle-timeout", "gateway-rs",
                                 "idle socket open");
    }

    TEST_STEP("Open 300 connections, then a normal request");
    for (i = 0; i < N_CONN; i++)
    {
        fds[i] = wh_connect(session, ports[0]);
        if (fds[i] >= 0)
            made++;
    }
    TEST_ARTIFACT("%s: %u of %d connections made", hyp, made, N_CONN);
    for (i = 0; i < N_CONN; i++)
        wh_close(session, fds[i]);
    SLEEP(1);
    wh_get_ring(session, ports[0], "2", 5000, &r);
    after = r.status;
    TEST_ARTIFACT("%s: a normal request afterwards gave status %d", hyp,
                  after);
    if (!wh_status_normal(after) && !bad)
    {
        bad = true;
        snprintf(why, sizeof(why), "no answer after 300 connections");
        tapi_cybersec_report_add(&report->cyber, TAPI_CYBERSEC_SEV_HIGH,
                                 "web.conn-flood", "gateway-rs",
                                 "no answer after flood");
    }
    if (bad)
        CASE_VERDICT("%s confirmed: %s", hyp, why);
    TEST_ARTIFACT("%s not confirmed: the limits hold", hyp);
}

static void
case_startup(tsapi_mde_session *session, const tsapi_mde_dut *dut,
             tsapi_mde_report *report)
{
    const char          *hyp = "gateway-startup-panic";
    tsapi_mde_sh_result  res = TSAPI_MDE_SH_RESULT_INIT;
    char                 err[1024];
    char                 gw[512];
    bool                 panic = false;
    int                  code;
    int                  s;

    TEST_STEP("Known-bad control: a planted panic must be judged unclean");
    if (startup_clean(101, "thread 'main' panicked at src/main.rs:39"))
        CASE_VERDICT("%s control-broken: a panic was judged clean", hyp);

    TEST_STEP("Build the gateway with a contract that lacks its row");
    if (!tsapi_mde_have(session, "cargo"))
        CASE_SKIP("There is no cargo on the agent");
    if (tsapi_mde_sh(session, 600000, &res,
                     "T=/tmp/webhard-norow && rm -rf $T && "
                     "mkdir -p $T/web && ln -s '%s/dist' $T/dist && "
                     "cp -r '%s/web/contract' '%s/web/gateway-rs' $T/web/ && "
                     "sed -i '/^gateway-rs/d' $T/web/contract/services.tab && "
                     "CARGO_TARGET_DIR=$T/target cargo build --release "
                     "--offline --manifest-path $T/web/gateway-rs/Cargo.toml "
                     ">$T/build.log 2>&1 || { tail -3 $T/build.log; exit 1; }",
                     dut->root, dut->root, dut->root) != 0 ||
        !tsapi_mde_sh_ok(&res))
    {
        tsapi_mde_sh_result_free(&res);
        CASE_VERDICT("%s not settled: the gateway with the changed contract "
                     "did not build", hyp);
    }
    tsapi_mde_sh_result_free(&res);

    TEST_STEP("Start it: the contract has no row for the gateway");
    snprintf(gw, sizeof(gw), "/tmp/webhard-norow/target/release/gateway-rs");
    if (!run_gateway(session, dut, gw, &code, err, sizeof(err)))
        CASE_VERDICT("%s not settled: the gateway did not run", hyp);
    TEST_ARTIFACT("%s: missing row: exit code %d, stderr: %.200s", hyp, code,
                  err);
    if (!startup_clean(code, err))
    {
        panic = true;
        tapi_cybersec_report_add(&report->cyber, TAPI_CYBERSEC_SEV_HIGH,
                                 "web.startup-panic", "gateway-rs",
                                 "missing row");
    }

    TEST_STEP("Start the gateway with its port already bound");
    s = bind_port(session, ports[0]);
    if (s < 0)
        CASE_VERDICT("%s not settled: the gateway port could not be bound "
                     "for the test", hyp);
    snprintf(gw, sizeof(gw), "%s/gateway-rs", dut->bin);
    if (!run_gateway(session, dut, gw, &code, err, sizeof(err)))
    {
        wh_close(session, s);
        CASE_VERDICT("%s not settled: the gateway did not run", hyp);
    }
    wh_close(session, s);
    TEST_ARTIFACT("%s: busy port: exit code %d, stderr: %.200s", hyp, code,
                  err);
    if (!startup_clean(code, err))
    {
        panic = true;
        tapi_cybersec_report_add(&report->cyber, TAPI_CYBERSEC_SEV_HIGH,
                                 "web.startup-panic", "gateway-rs",
                                 "busy port");
    }

    if (panic)
        CASE_VERDICT("%s confirmed: the gateway panicked or gave no clean "
                     "error on a bad start", hyp);
    TEST_ARTIFACT("%s not confirmed: clean errors and non-zero exits", hyp);
}

int
main(int argc, char **argv)
{
    tsapi_mde_session session;
    bool              session_up = false;
    tsapi_mde_dut     dut = { .root = NULL };
    tsapi_mde_report  report;
    tsapi_mde_web     web;
    bool              web_up = false;
    const char       *scenario;
    bool              startup;

    memset(&web, 0, sizeof(web));
    tsapi_mde_report_init(&report);
    TEST_START;
    TEST_GET_STRING_PARAM(scenario);
    startup = strcmp(scenario, "startup") == 0;

    TEST_STEP("Open a session on the Delta agent and locate the example");
    WH_OPEN(session, "wh_param", dut, session_up);
    if (!tsapi_mde_web_built(&session, &dut))
        TEST_SKIP("The web tier binaries are not built");
    if (!tapi_http_available(session.factory, 10000))
        TEST_SKIP("There is no curl on the agent");
    if (!read_contract(&session, &dut))
        TEST_VERDICT("The contract table has no row for the gateway or "
                     "service-go to read a port from");

    if (!startup)
    {
        TEST_STEP("Start the web tier");
        web_up = true;
        CHECK_RC(tsapi_mde_web_start(&session, &dut, &web));
    }

    if (strcmp(scenario, "hops") == 0)
        case_hops_value(&session, &report, true);
    else if (strcmp(scenario, "value") == 0)
        case_hops_value(&session, &report, false);
    else if (strcmp(scenario, "request_line") == 0)
        case_request_line(&session, &report);
    else if (startup)
        case_startup(&session, &dut, &report);
    else
        TEST_FAIL("Unknown scenario %s", scenario);

    if (skip_msg[0] != '\0')
        TEST_SKIP("%s", skip_msg);
    if (verdict_msg[0] != '\0')
        TEST_VERDICT("%s", verdict_msg);

    TEST_SUCCESS;

cleanup:

    if (web_up)
        tsapi_mde_web_stop(&web);
    tsapi_mde_report_free(&report);
    tsapi_mde_dut_free(&dut);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
