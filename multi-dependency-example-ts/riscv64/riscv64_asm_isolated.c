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

#include <stdio.h>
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

/* Short tail of a file in the work directory into the log. */
static void
iso_log_tail(tsapi_mde_session *session, tsapi_mde_sh_result *sh,
             const char *what, const char *file, unsigned int lines)
{
    if (tsapi_mde_sh(session, 30000, sh, "tail -n %u /tmp/mde-riscv64-iso/%s "
                     "2>&1", lines, file) == 0)
        RING("%s: %s", what, rv_tail(te_string_value(&sh->out), 1500));
}

/* Fail with a verdict when the key does not have the wanted value. */
#define ISO_WANT(_key, _val, _why) \
    do {                                                                \
        s = iso_get(out, _key, v, sizeof(v));                           \
        if (s == NULL || strcmp(s, _val) != 0)                          \
        {                                                               \
            iso_log_tail(&session, &sh, "build log tail",               \
                         "build-hid.log", 12);                          \
            TEST_VERDICT("H3 failed: %s", _why);                        \
        }                                                               \
    } while (0)

int
main(int argc, char **argv)
{
    tsapi_mde_session   session;
    bool                session_up = false;
    tsapi_mde_dut       dut;
    tsapi_mde_sh_result sh = TSAPI_MDE_SH_RESULT_INIT;
    const char         *top = getenv("TS_TOPDIR");
    const char         *out;
    char                v[64];
    char                base[16];
    char                hid[16];
    char                main_rc[16];
    const char         *s;

    TEST_START;

    memset(&dut, 0, sizeof(dut));

    TEST_STEP("Locate the example under test");
    TSAPI_MDE_OPEN_OR_SKIP(session, "rv_isolated", dut, session_up);
    if (top == NULL || top[0] == '\0')
        TEST_FAIL("TS_TOPDIR is not set");

    TEST_STEP("Build a copy with the full PATH and a copy without the "
              "riscv64 tools; run the suite script on each");
    CHECK_RC(tsapi_mde_sh(&session, 4500000, &sh,
                          "bash '%s/scripts/riscv64-isolated.sh' '%s' "
                          "/tmp/mde-riscv64-iso '%s'",
                          top, dut.root, top));
    if (!sh.started)
        TEST_FAIL("Cannot start the isolation script");
    out = te_string_value(&sh.out);
    RING("script output: %s", rv_tail(out, 1500));

    TEST_STEP("Control: the full PATH build must pass step 1 and not skip");
    s = iso_get(out, "real_tools", v, sizeof(v));
    if (s == NULL || strcmp(s, "1") != 0)
        TEST_VERDICT("H3 not settled: riscv64-linux-gnu-as and "
                     "riscv64-linux-gnu-ld are missing on the host");
    s = iso_get(out, "full_pyh", v, sizeof(v));
    if ((s != NULL && strcmp(s, "1") == 0) ||
        (iso_get(out, "full_step1", v, sizeof(v)) != NULL &&
         strcmp(v, "0") == 0))
    {
        iso_log_tail(&session, &sh, "control build log tail",
                     "build-full.log", 12);
        TEST_ARTIFACT("H3 control log: /tmp/mde-riscv64-iso/build-full.log "
                      "(step 1 of the full PATH build failed)");
        TEST_SKIP("H3 not settled: the control build stops at step 1 "
                  "(Python.h)");
    }
    s = iso_get(out, "full_skip_lines", v, sizeof(v));
    if (s == NULL || strcmp(s, "0") != 0)
        TEST_VERDICT("H3 failed: build.sh prints the skip line with the "
                     "riscv64 tools on PATH");
    s = iso_get(out, "full_rc", v, sizeof(v));
    if (s == NULL || strcmp(s, "0") != 0)
    {
        iso_log_tail(&session, &sh, "control build log tail",
                     "build-full.log", 12);
        TEST_VERDICT("H3 not settled: the control build does not exit 0");
    }
    s = iso_get(out, "full_asm_built", v, sizeof(v));
    if (s == NULL || strcmp(s, "1") != 0)
        TEST_VERDICT("H3 not settled: the control build made no "
                     "build/hello_riscv64");

    TEST_STEP("H3: build.sh with the riscv64 tools hidden");
    ISO_WANT("hidden", "1", "the riscv64 tools could not be hidden from PATH");
    ISO_WANT("hid_rc", "0", "build.sh does not exit 0 without the riscv64 "
                            "tools");
    ISO_WANT("hid_step1", "1", "build.sh stops before step 1 ends without "
                               "the riscv64 tools");
    ISO_WANT("hid_cpp_demo", "1", "build.sh left no dist/bin/cpp-demo");
    ISO_WANT("hid_rust_demo", "1", "build.sh left no dist/bin/rust-demo");
    ISO_WANT("hid_gateway_rs", "1", "build.sh left no dist/bin/gateway-rs");
    ISO_WANT("hid_service_go", "1", "build.sh left no dist/bin/service-go");
    ISO_WANT("hid_skip_exact", "1", "build.sh does not print the line "
             "'riscv64 example skipped: no toolchain'");
    ISO_WANT("hid_skip_lines", "1", "build.sh prints the skip line more "
             "than once");
    ISO_WANT("hid_asm_built", "0", "build/hello_riscv64 exists without the "
             "riscv64 tools");

    TEST_STEP("H4: the run script exit code on the main tree and on the "
              "two copies");
    s = iso_get(out, "run_rc_main", v, sizeof(v));
    snprintf(main_rc, sizeof(main_rc), "%s", s == NULL ? "?" : s);
    iso_log_tail(&session, &sh, "run script on the main tree, stdout tail",
                 "run-main.log", 15);
    s = iso_get(out, "run_rc_baseline", v, sizeof(v));
    if (s == NULL)
        TEST_VERDICT("H4 not settled: the baseline run script gave no "
                     "exit code");
    snprintf(base, sizeof(base), "%s", s);
    s = iso_get(out, "run_rc_hidden", v, sizeof(v));
    if (s == NULL)
        TEST_VERDICT("H4 not settled: the run script gave no exit code "
                     "after the hidden-tool build");
    snprintf(hid, sizeof(hid), "%s", s);
    TEST_ARTIFACT("H4 run script exit code, main tree: %s", main_rc);
    TEST_ARTIFACT("H4 run script exit code, baseline after full build: %s",
                  base);
    TEST_ARTIFACT("H4 run script exit code, after hidden-tool build: %s",
                  hid);
    if (strcmp(base, hid) != 0)
    {
        iso_log_tail(&session, &sh, "baseline run output",
                     "run-baseline.log", 8);
        iso_log_tail(&session, &sh, "hidden run output", "run-hidden.log", 8);
        TEST_VERDICT("H4 failed: the run script exit code differs after "
                     "the hidden-tool build");
    }
    if (strcmp(base, "1") == 0)
        TEST_ARTIFACT("H4: both exit codes are 1 (same before and after)");

    TEST_ARTIFACT("H3 settled: build.sh with the riscv64 tools hidden "
                  "exits 0, prints one skip line and builds no "
                  "hello_riscv64");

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
