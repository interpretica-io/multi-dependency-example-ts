/** @file
 * @brief riscv64 Group
 *
 * Settles H3: the normal build does not need a riscv64 tool. scripts/
 * riscv64-isolated.sh builds a control copy with the full PATH and a copy
 * with a PATH that holds none of them, and prints what it found.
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

#define ISO_OUT "/tmp/mde-riscv64-iso.out"

/* Value of a key in the raw output file: carriage returns stripped, first
 * whole line "key=..." only. Returns false when the key is missing. */
static bool
iso_get(tsapi_mde_session *session, tsapi_mde_sh_result *sh, const char *key,
        char *buf, size_t len)
{
    const char *o;
    size_t      klen = strlen(key);

    if (tsapi_mde_sh(session, 30000, sh, "tr -d '\\r' < " ISO_OUT
                     " | grep -m1 -x '%s=.*'", key) != 0 || !sh->started)
        return false;
    o = te_string_value(&sh->out);
    if (o == NULL || strncmp(o, key, klen) != 0 || o[klen] != '=')
        return false;
    snprintf(buf, len, "%s", o + klen + 1);
    buf[strcspn(buf, "\r\n")] = '\0';
    return true;
}

/* The whole raw output file into the log, in pieces. */
static void
iso_print_file(tsapi_mde_session *session, tsapi_mde_sh_result *sh)
{
    unsigned int from;

    for (from = 1; from <= 400; from += 25)
    {
        if (tsapi_mde_sh(session, 30000, sh, "sed -n '%u,%up' " ISO_OUT
                         " | cut -c1-200", from, from + 24) != 0)
            break;
        if (te_string_value(&sh->out)[0] == '\0')
            break;
        RING("script output, from line %u:\n%s", from,
             rv_tail(te_string_value(&sh->out), 1800));
    }
}

/* Short tail of a file in the work directory into the log. */
static void
iso_log_tail(tsapi_mde_session *session, tsapi_mde_sh_result *sh,
             const char *what, const char *file, unsigned int lines)
{
    if (tsapi_mde_sh(session, 30000, sh, "tail -n %u /tmp/mde-riscv64-iso/%s "
                     "2>&1 | cut -c1-200", lines, file) == 0)
        RING("%s: %s", what, rv_tail(te_string_value(&sh->out), 1500));
}

/* Read a required key; on a missing one print the raw file and fail. */
#define ISO_REQ(_key, _var)                                             \
    do {                                                                \
        if (!iso_get(&session, &sh, _key, _var, sizeof(_var)))          \
        {                                                               \
            iso_print_file(&session, &sh);                              \
            TEST_VERDICT("H3 failed: key %s is missing in the "         \
                         "script output", _key);                        \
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
    char                hid_rc[16], hid_asm[16], hid_skip[16], full_rc[16];
    char                full_asm[16], hidden[16], reused[16], hid_lines[16];

    TEST_START;

    memset(&dut, 0, sizeof(dut));

    TEST_STEP("Locate the example under test");
    TSAPI_MDE_OPEN_OR_SKIP(session, "rv_isolated", dut, session_up);
    if (top == NULL || top[0] == '\0')
        TEST_FAIL("TS_TOPDIR is not set");

    TEST_STEP("Build with the full PATH (or reuse that build) and with the "
              "riscv64 tools hidden; write the script output to a file");
    CHECK_RC(tsapi_mde_sh(&session, 3900000, &sh,
                          "bash '%s/scripts/riscv64-isolated.sh' '%s' "
                          "/tmp/mde-riscv64-iso '%s' > " ISO_OUT
                          " 2>/dev/null; echo script_exit=$?",
                          top, dut.root, top));
    if (!sh.started)
        TEST_FAIL("Cannot start the isolation script");
    iso_print_file(&session, &sh);

    TEST_STEP("Read the keys with grep -x on the file");
    ISO_REQ("hid_rc", hid_rc);
    ISO_REQ("hid_asm_built", hid_asm);
    ISO_REQ("hid_skip_exact", hid_skip);
    ISO_REQ("full_rc", full_rc);
    ISO_REQ("full_asm_built", full_asm);
    if (!iso_get(&session, &sh, "hidden", hidden, sizeof(hidden)))
        snprintf(hidden, sizeof(hidden), "(missing)");
    if (!iso_get(&session, &sh, "full_reused", reused, sizeof(reused)))
        snprintf(reused, sizeof(reused), "?");
    if (!iso_get(&session, &sh, "hid_skip_lines", hid_lines,
                 sizeof(hid_lines)))
        snprintf(hid_lines, sizeof(hid_lines), "?");

    TEST_STEP("H3: control build, then the build with the tools hidden");
    if (strcmp(hidden, "1") != 0)
        RING("hidden=%s (information only, not a gate)", hidden);
    if (strcmp(full_rc, "0") != 0 || strcmp(full_asm, "1") != 0)
    {
        iso_log_tail(&session, &sh, "control build log tail",
                     "build-full.log", 12);
        TEST_VERDICT("H3 failed: the control build does not exit 0 and "
                     "build the riscv64 example");
    }
    if (strcmp(hid_rc, "0") != 0 || strcmp(hid_asm, "0") != 0 ||
        strcmp(hid_skip, "1") != 0)
    {
        iso_log_tail(&session, &sh, "hidden build log tail",
                     "build-hid.log", 12);
        TEST_VERDICT("H3 failed: with the riscv64 tools hidden build.sh "
                     "must exit 0, build no riscv64 example and print the "
                     "skip line once");
    }

    TEST_ARTIFACT("H3 settled: full_rc=%s full_asm_built=%s hid_rc=%s "
                  "hid_asm_built=%s hid_skip_exact=%s hid_skip_lines=%s "
                  "hidden=%s (information) full_reused=%s",
                  full_rc, full_asm, hid_rc, hid_asm, hid_skip, hid_lines,
                  hidden, reused);

    TEST_SUCCESS;

cleanup:

    if (session_up)
    {
        tsapi_mde_sh_result rm = TSAPI_MDE_SH_RESULT_INIT;

        tsapi_mde_sh(&session, 120000, &rm, "rm -rf /tmp/mde-riscv64-iso "
                     ISO_OUT);
        tsapi_mde_sh_result_free(&rm);
    }
    tsapi_mde_sh_result_free(&sh);
    tsapi_mde_dut_free(&dut);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
