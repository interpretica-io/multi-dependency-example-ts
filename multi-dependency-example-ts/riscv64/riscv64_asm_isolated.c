/** @file
 * @brief riscv64 Group
 *
 * Settles H3: the normal build does not need a riscv64 tool. scripts/
 * riscv64-isolated.sh builds a copy of the example with a PATH that holds
 * none of them and prints what it found; the suite's run script must exit
 * as before.
 *
 * Copyright (C) 2026 midair <midair@localhost>
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "riscv64/riscv64_asm_isolated"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_mde.h"
#include "riscv64_common.h"

/* Value of key=value line in the script's output, or NULL. */
static const char *
iso_get(const char *text, const char *key, char *buf, size_t len)
{
    size_t      klen = strlen(key);
    const char *p = text;

    while (p != NULL && *p != '\0')
    {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=')
        {
            size_t n = strcspn(p + klen + 1, "\n");

            if (n >= len)
                n = len - 1;
            memcpy(buf, p + klen + 1, n);
            buf[n] = '\0';
            return buf;
        }
        p = strchr(p, '\n');
        if (p != NULL)
            p++;
    }
    return NULL;
}

int
main(int argc, char **argv)
{
    tsapi_mde_session   session;
    bool                session_up = false;
    tsapi_mde_dut       dut;
    tsapi_mde_sh_result sh = TSAPI_MDE_SH_RESULT_INIT;
    const char         *top = getenv("TS_TOPDIR");
    char                v[64];
    const char         *s;
    unsigned int        i;
    static const char  *keys[] = {
        "hidden", "build_rc", "cpp_demo", "rust_demo", "gateway_rs",
        "service_go", "asm_built", "skip_line", "run_rc_before",
        "run_rc_after",
    };
    /* Expected value of each key, in the same order. */
    static const char  *want[] = {
        "1", "0", "1", "1", "1", "1", "0", "1", NULL, NULL,
    };
    static const char  *what[] = {
        "the riscv64 tools could not be hidden from PATH",
        "build.sh does not exit 0 without the riscv64 tools",
        "build.sh left no dist/bin/cpp-demo",
        "build.sh left no dist/bin/rust-demo",
        "build.sh left no dist/bin/gateway-rs",
        "build.sh left no dist/bin/service-go",
        "a riscv64 binary appeared without the tools",
        "build.sh does not say the riscv64 step was skipped",
        NULL, NULL,
    };
    char                after[16];

    TEST_START;

    memset(&dut, 0, sizeof(dut));

    TEST_STEP("Locate the example under test");
    TSAPI_MDE_OPEN_OR_SKIP(session, "rv_isolated", dut, session_up);
    if (top == NULL || top[0] == '\0')
        TEST_FAIL("TS_TOPDIR is not set");

    TEST_STEP("Build a copy with the riscv64 tools hidden, run the suite "
              "script before and after");
    CHECK_RC(tsapi_mde_sh(&session, 3000000, &sh,
                          "bash '%s/scripts/riscv64-isolated.sh' '%s' "
                          "/tmp/mde-riscv64-iso '%s'",
                          top, dut.root, top));
    RING("script output: %s", rv_tail(te_string_value(&sh.out), 1500));
    if (!sh.started)
        TEST_FAIL("Cannot start the isolation script");

    TEST_STEP("Check what the script found");
    for (i = 0; i < 8; i++)
    {
        s = iso_get(te_string_value(&sh.out), keys[i], v, sizeof(v));
        if (s == NULL || strcmp(s, want[i]) != 0)
        {
            CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                                  "tail -n 12 /tmp/mde-riscv64-iso/build.log"
                                  " 2>&1"));
            RING("build log tail: %s", rv_tail(te_string_value(&sh.out),
                                               1500));
            TEST_VERDICT("H3 failed: %s", what[i]);
        }
    }

    TEST_STEP("The run script must exit as before");
    s = iso_get(te_string_value(&sh.out), "run_rc_before", v, sizeof(v));
    if (s == NULL)
        TEST_VERDICT("H3 not settled: the run script gave no exit code");
    strncpy(after, s, sizeof(after) - 1);
    after[sizeof(after) - 1] = '\0';
    s = iso_get(te_string_value(&sh.out), "run_rc_after", v, sizeof(v));
    if (s == NULL || strcmp(s, after) != 0)
    {
        CHECK_RC(tsapi_mde_sh(&session, 30000, &sh,
                              "tail -n 6 /tmp/mde-riscv64-iso/run-before.log"
                              " /tmp/mde-riscv64-iso/run-after.log 2>&1"));
        RING("run script output: %s", rv_tail(te_string_value(&sh.out),
                                              1500));
        TEST_VERDICT("H3 failed: the run script exits differently "
                     "without the riscv64 tools");
    }

    TEST_ARTIFACT("H3 settled: the build and the run script do not need "
                  "a riscv64 tool");
    TEST_ARTIFACT("run script exit code (same with and without the "
                  "tools): %s", after);

    TEST_SUCCESS;

cleanup:

    if (session_up)
    {
        tsapi_mde_sh_result rm = TSAPI_MDE_SH_RESULT_INIT;

        tsapi_mde_sh(&session, 120000, &rm, "rm -rf /tmp/mde-riscv64-iso");
        tsapi_mde_sh_result_free(&rm);
    }
    tsapi_mde_sh_result_free(&sh);
    tsapi_mde_dut_free(&dut);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
