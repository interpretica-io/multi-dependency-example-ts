/** @file
 * @brief arm64 Group
 *
 * Settles H3: the project's own arm64 run script (src/arm64/run.sh) runs
 * with the live run's TE variables unset and a time limit of 60 seconds; it
 * must exit 0 in time and print the line the source writes. The test fails
 * when the script is absent. scripts/arm64-isolated.sh does the nested run
 * and prints key=value lines into a file.
 *
 * Copyright (C) 2026 midair <midair@localhost>
 *
 * @author midair <midair@localhost>
 */

#define TE_TEST_NAME    "arm64/arm64_asm_isolated"

#include "te_config.h"

#include <stdio.h>
#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_mde.h"
#include "arm64_common.h"

#define A64_ISO_OUT     "/tmp/mde-arm64-iso.out"
#define A64_ISO_WORK    "/tmp/mde-arm64-iso"

/* Value of a key of the raw output file; false when it is missing. */
static bool
iso_get(tsapi_mde_session *session, tsapi_mde_sh_result *sh, const char *key,
        char *buf, size_t len)
{
    const char *o;
    size_t      klen = strlen(key);

    if (tsapi_mde_sh(session, 30000, sh, "tr -d '\\r' < " A64_ISO_OUT
                     " | grep -m1 -x '%s=.*'", key) != 0 || !sh->started)
        return false;
    o = te_string_value(&sh->out);
    if (o == NULL || strncmp(o, key, klen) != 0 || o[klen] != '=')
        return false;
    snprintf(buf, len, "%s", o + klen + 1);
    buf[strcspn(buf, "\r\n")] = '\0';
    return true;
}

#define ISO_REQ(_key, _var)                                             \
    do {                                                                \
        if (!iso_get(&session, &sh, _key, _var, sizeof(_var)))          \
        {                                                               \
            if (tsapi_mde_sh(&session, 30000, &sh, "head -n 20 "        \
                             A64_ISO_OUT " | cut -c1-200") == 0)        \
                RING("script output: %s",                               \
                     rv_tail(te_string_value(&sh.out), 1500));          \
            TEST_VERDICT("H3 failed: key %s is missing in the "         \
                         "script output", _key);                        \
        }                                                               \
    } while (0)

int
main(int argc, char **argv)
{
    tsapi_mde_session   session;
    bool                session_up = false;
    const char         *root = NULL;
    tsapi_mde_sh_result sh = TSAPI_MDE_SH_RESULT_INIT;
    te_string           src = TE_STRING_INIT;
    te_string           checked = TE_STRING_INIT;
    te_string           script = TE_STRING_INIT;
    char                expect[256];
    const char         *top = getenv("TS_TOPDIR");
    char                rc_s[16], timed[16], line[128], leaked[16];

    TEST_START;

    TEST_STEP("Locate the example under test");
    A64_ROOT_OR_FAIL(root, "H3");
    CHECK_RC(tsapi_mde_session_init(&session, "a64_isolated"));
    session_up = true;
    if (top == NULL || top[0] == '\0')
        TEST_FAIL("TS_TOPDIR is not set");

    te_string_append(&script, "%s/" A64_RUN_SCRIPT, root);
    if (!tsapi_mde_exists(&session, script.ptr))
        TEST_VERDICT("H3 failed: the arm64 run script is absent: %s",
                     script.ptr);

    TEST_STEP("Check the emulator and the cross tools");
    if (!tsapi_mde_have(&session, "aarch64-linux-gnu-as") ||
        !tsapi_mde_have(&session, "aarch64-linux-gnu-ld") ||
        !(tsapi_mde_have(&session, "qemu-aarch64") ||
          tsapi_mde_have(&session, "qemu-aarch64-static")))
        TEST_SKIP("H3: no aarch64 cross tools or qemu-aarch64 on the agent");
    if (!a64_source(&session, root, &src, &checked))
        TEST_VERDICT(A64_MISSING " (H3): %s", checked.ptr);
    if (!a64_expected(&session, src.ptr, expect, sizeof(expect)))
        TEST_VERDICT("H3 failed: no .ascii or .asciz string in the source");

    TEST_STEP("Run the project's run script, isolated");
    CHECK_RC(tsapi_mde_sh(&session, 240000, &sh,
                          "bash '%s/scripts/arm64-isolated.sh' '%s' "
                          A64_ISO_WORK " > " A64_ISO_OUT
                          " 2>/dev/null; echo script_exit=$?",
                          top, script.ptr));
    if (!sh.started)
        TEST_FAIL("Cannot start the isolation script");

    TEST_STEP("Read the keys");
    ISO_REQ("run_rc", rc_s);
    ISO_REQ("timed_out", timed);
    ISO_REQ("run_line", line);
    if (!iso_get(&session, &sh, "leaked", leaked, sizeof(leaked)))
        snprintf(leaked, sizeof(leaked), "?");
    RING("run_rc=%s timed_out=%s run_line=%s leaked=%s", rc_s, timed, line,
         leaked);

    TEST_STEP("H3: exit code 0, no timeout");
    if (strcmp(timed, "0") != 0)
        TEST_VERDICT("H3 failed: the run script hit the 60 second limit");
    if (strcmp(rc_s, "0") != 0)
        TEST_VERDICT("H3 failed: the run script does not exit 0 with the "
                     "TE variables unset");
    if (strcmp(line, expect) != 0)
        TEST_VERDICT("H3 failed: the isolated run printed the wrong line");

    TEST_ARTIFACT("H3 run script: %s", script.ptr);
    TEST_ARTIFACT("H3 found: run_rc=%s timed_out=%s run_line=%s "
                  "leaked_te_variables=%s", rc_s, timed, line, leaked);

    TEST_SUCCESS;

cleanup:

    if (session_up)
    {
        tsapi_mde_sh_result rm = TSAPI_MDE_SH_RESULT_INIT;

        tsapi_mde_sh(&session, 60000, &rm, "rm -rf " A64_ISO_WORK " "
                     A64_ISO_OUT);
        tsapi_mde_sh_result_free(&rm);
    }
    te_string_free(&src);
    te_string_free(&checked);
    te_string_free(&script);
    tsapi_mde_sh_result_free(&sh);
    if (session_up)
        tsapi_mde_session_fini(&session);

    TEST_END;
}
