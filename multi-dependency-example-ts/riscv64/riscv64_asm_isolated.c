/** @file
 * @brief riscv64 Group
 *
 * Settles H3 and H4: the normal build does not need a riscv64 tool. scripts/
 * riscv64-isolated.sh builds a control copy with the full PATH and a copy
 * with a PATH that holds none of them, and prints what it found; the
 * suite's run script must exit the same after both.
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

/* The last 30 lines of a log in the work directory, as artifacts. */
static void
iso_artifact_tail(tsapi_mde_session *session, tsapi_mde_sh_result *sh,
                  const char *what, const char *file)
{
    unsigned int from;

    for (from = 1; from <= 30; from += 10)
    {
        if (tsapi_mde_sh(session, 30000, sh, "tail -n 30 "
                         "/tmp/mde-riscv64-iso/%s 2>&1 | sed -n '%u,%up' "
                         "| cut -c1-200", file, from, from + 9) == 0)
            TEST_ARTIFACT("%s, lines %u-%u of the last 30:\n%s", what, from,
                          from + 9, rv_tail(te_string_value(&sh->out), 1500));
    }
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

    TEST_STEP("Control: the build with the full PATH must exit 0");
    s = iso_get(out, "real_tools", v, sizeof(v));
    if (s == NULL || strcmp(s, "1") != 0)
        TEST_SKIP("environment: riscv64 tools are missing on the host, "
                  "so there is no control build");
    s = iso_get(out, "full_rc", v, sizeof(v));
    snprintf(base, sizeof(base), "%s", s == NULL ? "?" : s);
    TEST_ARTIFACT("H3 control build exit code: %s", base);
    iso_artifact_tail(&session, &sh, "H3 control build log", "build-full.log");
    if (strcmp(base, "0") != 0)
    {
        char step[128];

        s = iso_get(out, "full_step", step, sizeof(step));
        TEST_ARTIFACT("H3 control build failed at: %s",
                      s == NULL ? "unknown" : s);
        TEST_SKIP("environment: control build failed at %s",
                  s == NULL ? "unknown" : s);
    }
    s = iso_get(out, "full_skip_lines", v, sizeof(v));
    if (s == NULL || strcmp(s, "0") != 0)
        TEST_VERDICT("H3 failed: build.sh prints the skip line with the "
                     "riscv64 tools on PATH");
    s = iso_get(out, "full_asm_built", v, sizeof(v));
    if (s == NULL || strcmp(s, "1") != 0)
        TEST_VERDICT("H3 failed: the control build with the riscv64 tools "
                     "made no build/hello_riscv64");

    TEST_STEP("H3: build.sh with the riscv64 tools hidden");
    s = iso_get(out, "hid_rc", v, sizeof(v));
    snprintf(hid, sizeof(hid), "%s", s == NULL ? "?" : s);
    TEST_ARTIFACT("H3 hidden-tools build exit code: %s", hid);
    iso_artifact_tail(&session, &sh, "H3 hidden-tools build log",
                      "build-hid.log");
    ISO_WANT("hidden", "1", "the riscv64 tools could not be hidden from PATH");
    ISO_WANT("hid_rc", "0", "build.sh does not exit 0 without the riscv64 "
                            "tools");
    ISO_WANT("hid_skip_exact", "1", "build.sh does not print the line "
             "'riscv64 example skipped: no toolchain'");
    ISO_WANT("hid_skip_lines", "1", "build.sh prints the skip line more "
             "than once");
    ISO_WANT("hid_asm_files", "0", "a hello_riscv64 file exists without the "
             "riscv64 tools");

    TEST_STEP("H4: the run script exit code after the full build and after "
              "the hidden-tools build");
    s = iso_get(out, "run_rc_full", v, sizeof(v));
    if (s == NULL)
        TEST_VERDICT("H4 not settled: the run script gave no exit code "
                     "after the full build");
    snprintf(base, sizeof(base), "%s", s);
    s = iso_get(out, "run_rc_hidden", v, sizeof(v));
    if (s == NULL)
        TEST_VERDICT("H4 not settled: the run script gave no exit code "
                     "after the hidden-tool build");
    snprintf(hid, sizeof(hid), "%s", s);
    TEST_ARTIFACT("H4 rc_full: %s", base);
    TEST_ARTIFACT("H4 rc_hidden: %s", hid);
    if (strcmp(base, hid) != 0)
    {
        iso_log_tail(&session, &sh, "full run output", "run-baseline.log", 8);
        iso_log_tail(&session, &sh, "hidden run output", "run-hidden.log", 8);
        TEST_VERDICT("H4 failed: the run script exit code differs after "
                     "the hidden-tool build");
    }

    TEST_ARTIFACT("H3 settled: build.sh with the riscv64 tools hidden "
                  "exits 0, prints one skip line and builds no "
                  "hello_riscv64");
    TEST_ARTIFACT("H4 settled: the run script exit code is the same after "
                  "both builds");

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
