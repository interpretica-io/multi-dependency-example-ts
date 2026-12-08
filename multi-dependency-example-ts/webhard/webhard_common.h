/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */
/** @file
 * @brief Web hardening group helpers
 *
 * Raw TCP clients that run on the Delta agent through tapi_rpc (a request
 * line that tapi_http cannot send, silent connections, a body that
 * stalls), a listener that never closes (the known-bad control of the
 * checks), the services started as tapi_job jobs, and the parsing of the
 * answer. Static inline only: each test is built from a single .c file.
 *
 * The ports come from the suite's own contract table (tsapi_mde_web),
 * never from a path of the analysed project.
 *
 * @author midair <midair@localhost>
 */

#ifndef __WEBHARD_COMMON_H__
#define __WEBHARD_COMMON_H__

#include "te_config.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tapi_test.h"
#include "tapi_rpc.h"
#include "tapi_rpc_socket.h"
#include "tapi_rpc_unistd.h"
#include "te_str.h"
#include "te_string.h"
#include "tsapi_mde.h"
#include "tsapi_mde_mi.h"
#include "tsapi_mde_report.h"
#include "tsapi_mde_web.h"

/** The gateway and service-go in the tier (contract order). */
#define WH_GW   0
#define WH_GO   1

/** Highest hop count the product accepts. */
#define WH_MAX_HOPS 6

/** Size of the reply buffer. */
#define WH_BUF  8192

/** What one exchange with a service showed. */
typedef struct wh_reply {
    bool    connected;  /**< The TCP connection was made. */
    bool    closed;     /**< The peer closed (EOF or reset) in time. */
    int     status;     /**< HTTP status, 0 if none was read. */
    size_t  nbytes;     /**< Bytes sent. */
    size_t  len;        /**< Bytes of the reply kept. */
    double  elapsed_s;  /**< Time of the whole exchange. */
    char    buf[WH_BUF + 1];  /**< The first bytes of the reply. */
} wh_reply;

/** Open a session on the Delta agent and locate the example. */
#define WH_OPEN(_session, _name, _dut, _up) \
    do {                                                                  \
        te_errno rc_ = tsapi_mde_session_init_ta(&(_session),             \
                                                 TSAPI_MDE_TA_DELTA,      \
                                                 (_name));                \
                                                                          \
        if (rc_ != 0)                                                     \
            TEST_FAIL("Cannot open a session on the Delta agent: %r",     \
                      rc_);                                               \
        (_up) = true;                                                     \
        rc_ = tsapi_mde_dut_open(&(_session), &(_dut));                   \
        if (TE_RC_GET_ERROR(rc_) == TE_ENOENT)                            \
            TEST_SKIP("The example is not built, there is no service "    \
                      "to attack");                                       \
        if (rc_ != 0)                                                     \
            TEST_FAIL("Cannot locate the example: %r", rc_);              \
    } while (0)

/** Address of 127.0.0.1:port. */
static inline void
wh_addr(struct sockaddr_in *sa, unsigned int port)
{
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = htons(port);
    sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
}

/** Connect from the agent; -1 if it cannot. */
static inline int
wh_connect(tsapi_mde_session *session, unsigned int port)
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
    if (rpc_connect(session->pco, s, (const struct sockaddr *)&sa) < 0)
    {
        RPC_AWAIT_ERROR(session->pco);
        rpc_close(session->pco, s);
        return -1;
    }
    return s;
}

/** Close a descriptor on the agent. */
static inline void
wh_close(tsapi_mde_session *session, int s)
{
    if (s >= 0)
    {
        RPC_AWAIT_ERROR(session->pco);
        rpc_close(session->pco, s);
    }
}

/**
 * Read from @p s until the peer closes or @p timeout_ms passes; keep the
 * start of what came in the reply.
 */
static inline void
wh_read(tsapi_mde_session *session, int s, double timeout_ms, wh_reply *r)
{
    double t0 = tsapi_mde_now();
    char   tmp[2048];

    for (;;)
    {
        double            left = timeout_ms - (tsapi_mde_now() - t0) * 1000.0;
        struct rpc_pollfd pfd = { .fd = s, .events = RPC_POLLIN };
        int               n;
        ssize_t           got;

        if (left < 1)
            return;
        RPC_AWAIT_ERROR(session->pco);
        n = rpc_poll(session->pco, &pfd, 1, (int)left);
        if (n <= 0)
            return;
        RPC_AWAIT_ERROR(session->pco);
        got = rpc_recv(session->pco, s, tmp, sizeof(tmp), 0);
        if (got <= 0)
        {
            r->closed = true;
            return;
        }
        if (r->len < WH_BUF)
        {
            size_t take = (size_t)got;

            if (take > WH_BUF - r->len)
                take = WH_BUF - r->len;
            memcpy(r->buf + r->len, tmp, take);
            r->len += take;
            r->buf[r->len] = '\0';
        }
    }
}

/** Status of the reply from its first line; 0 if there is none. */
static inline int
wh_status(const wh_reply *r)
{
    int code = 0;

    if (r->len > 12 && strncmp(r->buf, "HTTP/1.", 7) == 0 &&
        sscanf(r->buf + 8, " %d", &code) == 1)
        return code;
    return 0;
}

/**
 * Connect, send one request and read the answer.
 *
 * @param session   Session.
 * @param port      Port.
 * @param req       Request bytes.
 * @param timeout_ms    How long to wait for the end of the answer.
 * @param r         Result.
 */
static inline void
wh_exchange(tsapi_mde_session *session, unsigned int port, const char *req,
            double timeout_ms, wh_reply *r)
{
    double t0 = tsapi_mde_now();
    int    s;

    memset(r, 0, sizeof(*r));
    s = wh_connect(session, port);
    if (s < 0)
    {
        r->elapsed_s = tsapi_mde_now() - t0;
        return;
    }
    r->connected = true;
    RPC_AWAIT_ERROR(session->pco);
    if (rpc_send(session->pco, s, req, strlen(req), RPC_MSG_NOSIGNAL) > 0)
        r->nbytes = strlen(req);
    wh_read(session, s, timeout_ms, r);
    r->status = wh_status(r);
    r->elapsed_s = tsapi_mde_now() - t0;
    wh_close(session, s);
}

/** GET /ring on the port with a literal hops text. */
static inline void
wh_get_ring(tsapi_mde_session *session, unsigned int port, const char *hops,
            double timeout_ms, wh_reply *r)
{
    char req[256];

    snprintf(req, sizeof(req),
             "GET /ring?value=1&hops=%s HTTP/1.1\r\nHost: 127.0.0.1\r\n"
             "Connection: close\r\n\r\n", hops);
    wh_exchange(session, port, req, timeout_ms, r);
}

/** Whether a status is a normal answer of a valid request. */
static inline bool
wh_status_normal(int status)
{
    /* 200, or the documented answer when the upstream is not reachable. */
    return status == 200 || status == 502 || status == 503 || status == 504;
}

/**
 * Largest hop count a body shows: every "hops=N" is read; -1 if there is
 * none. @p steps gets the number of those lines.
 */
static inline long
wh_body_hops(const char *text, unsigned int *steps)
{
    const char *p = text;
    long        max = -1;
    bool        any = false;

    *steps = 0;
    while ((p = strstr(p, "hops=")) != NULL)
    {
        char *end;
        long  v = strtol(p + 5, &end, 10);

        if (end != p + 5)
        {
            if (!any || v > max)
                max = v;
            any = true;
            (*steps)++;
        }
        p += 5;
    }
    return any ? max : -1;
}

/** Whether a service job still runs. */
static inline bool
wh_alive(tsapi_mde_web *web, unsigned int idx)
{
    te_errno rc;

    if (web->svc[idx].job == NULL)
        return false;
    rc = tapi_job_wait(web->svc[idx].job, 0, NULL);
    return TE_RC_GET_ERROR(rc) == TE_EINPROGRESS;
}

/**
 * Listener that accepts nothing and closes nothing; a connection to it
 * stays open for good. Returns the descriptor, the port in @p port.
 */
static inline int
wh_listener(tsapi_mde_session *session, unsigned int *port)
{
    struct sockaddr_in sa;
    socklen_t          len = sizeof(sa);
    int                s;

    wh_addr(&sa, 0);
    RPC_AWAIT_ERROR(session->pco);
    s = rpc_socket(session->pco, RPC_PF_INET, RPC_SOCK_STREAM,
                   RPC_PROTO_DEF);
    if (s < 0)
        return -1;
    RPC_AWAIT_ERROR(session->pco);
    if (rpc_bind(session->pco, s, (const struct sockaddr *)&sa) < 0)
        goto fail;
    RPC_AWAIT_ERROR(session->pco);
    if (rpc_listen(session->pco, s, 512) < 0)
        goto fail;
    RPC_AWAIT_ERROR(session->pco);
    if (rpc_getsockname(session->pco, s, (struct sockaddr *)&sa, &len) < 0)
        goto fail;
    *port = ntohs(sa.sin_port);
    return s;

fail:
    wh_close(session, s);
    return -1;
}

/**
 * Send a request line of @p total bytes with no newline: "GET /" and then
 * 'A'. Stops at once when the peer closes or at @p limit_ms.
 *
 * @param[out] sent     Bytes written to the socket.
 */
static inline void
wh_send_endless_line(tsapi_mde_session *session, int s, size_t total,
                     double limit_ms, size_t *sent, wh_reply *r)
{
    static char chunk[16384];
    double      t0 = tsapi_mde_now();
    size_t      done = 0;
    const char  head[] = "GET /";

    memset(chunk, 'A', sizeof(chunk));
    memcpy(chunk, head, sizeof(head) - 1);

    while (done < total)
    {
        size_t  want = total - done < sizeof(chunk) ? total - done :
                                                      sizeof(chunk);
        double  left = limit_ms - (tsapi_mde_now() - t0) * 1000.0;
        struct rpc_pollfd pfd = { .fd = s, .events = RPC_POLLOUT };
        ssize_t n;

        if (left < 1)
            break;
        RPC_AWAIT_ERROR(session->pco);
        if (rpc_poll(session->pco, &pfd, 1, (int)left) <= 0)
            break;
        if ((pfd.revents & (RPC_POLLERR | RPC_POLLHUP)) != 0)
        {
            r->closed = true;
            break;
        }
        RPC_AWAIT_ERROR(session->pco);
        n = rpc_send(session->pco, s, chunk, want,
                     RPC_MSG_NOSIGNAL | RPC_MSG_DONTWAIT);
        if (n < 0)
        {
            if (RPC_ERRNO(session->pco) == RPC_EAGAIN)
                continue;
            r->closed = true;
            break;
        }
        /* Only the first chunk carries the "GET /" head. */
        if (done == 0)
            memset(chunk, 'A', sizeof(chunk));
        done += (size_t)n;
    }
    *sent = done;
}

/**
 * Count the descriptors among @p fds whose peer closed them. Data that
 * came first is read away.
 */
static inline unsigned int
wh_count_closed(tsapi_mde_session *session, const int *fds, unsigned int n)
{
    unsigned int i;
    unsigned int closed = 0;

    for (i = 0; i < n; i++)
    {
        bool gone = false;
        int  k;

        for (k = 0; k < 16 && !gone; k++)
        {
            struct rpc_pollfd pfd = { .fd = fds[i], .events = RPC_POLLIN };
            char              tmp[1024];
            ssize_t           got;

            RPC_AWAIT_ERROR(session->pco);
            if (rpc_poll(session->pco, &pfd, 1, 0) <= 0)
                break;
            RPC_AWAIT_ERROR(session->pco);
            got = rpc_recv(session->pco, fds[i], tmp, sizeof(tmp),
                           RPC_MSG_DONTWAIT);
            if (got == 0 || (got < 0 &&
                             RPC_ERRNO(session->pco) != RPC_EAGAIN))
                gone = true;
        }
        if (gone)
            closed++;
    }
    return closed;
}

/** Note a hypothesis finding in the report. */
#define WH_FINDING(_report, _check, _subject, ...) \
    tapi_cybersec_report_add(&(_report)->cyber, TAPI_CYBERSEC_SEV_HIGH,  \
                             (_check), (_subject), __VA_ARGS__)

/**
 * A valid GET with hops=2 on the gateway and on service-go: each must give
 * a normal status within 2 s and its process must run.
 *
 * @param[out] why  Stable text of what failed, "" if nothing.
 *
 * @return @c true if both services serve.
 */
static inline bool
wh_survive(tsapi_mde_session *session, tsapi_mde_web *web, tsapi_mde_report *report,
           const char *when, char *why, size_t why_size)
{
    static const unsigned int idx[] = { WH_GW, WH_GO };
    wh_reply                  r;
    unsigned int              i;
    bool                      ok = true;

    why[0] = '\0';
    for (i = 0; i < TE_ARRAY_LEN(idx); i++)
    {
        const char *name = web->svc[idx[i]].name;

        wh_get_ring(session, web->svc[idx[i]].port, "2", 5000, &r);
        if (!wh_alive(web, idx[i]))
        {
            WH_FINDING(report, "web.process-died", name, "gone %s", when);
            snprintf(why, why_size, "%s died", name);
            ok = false;
        }
        else if (!r.connected || !wh_status_normal(r.status) ||
                 r.elapsed_s > 2.0)
        {
            WH_FINDING(report, "web.valid-request", name,
                       "no normal answer in 2 s %s", when);
            snprintf(why, why_size, "%s gave no normal answer within 2 s",
                     name);
            ok = false;
        }
        else
            RING("webhard: %s answered %d in %.3f s %s", name, r.status,
                 r.elapsed_s, when);
    }
    return ok;
}

#endif /* !__WEBHARD_COMMON_H__ */
