/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */

#ifndef __ARM64_COMMON_H__
#define __ARM64_COMMON_H__

#include "../riscv64/riscv64_common.h"

/** The directory of the example in the project, under the project root. */
#define A64_DIR         "src/arm64"
/** The names the source may have, in the order they are tried. */
#define A64_SRC_UPPER   A64_DIR "/hello.S"
#define A64_SRC_LOWER   A64_DIR "/hello.s"
/** The run script of the project's example. */
#define A64_RUN_SCRIPT  A64_DIR "/run.sh"
/** e_machine of AArch64. */
#define A64_MACHINE     0xB7

/** Where the tests assemble. */
#define A64_WORK        "/tmp/mde-arm64-build"

/** Verdict text when the project has no source. */
#define A64_MISSING     "arm64 example source missing"

/**
 * Find the project's own source (hello.S, else hello.s).
 *
 * @param[in]  session  Session.
 * @param[in]  root     Project root on the agent.
 * @param[out] src      Path found, empty when none.
 * @param[out] checked  Paths that were checked.
 *
 * @return @c true when a source exists.
 */
static inline bool
a64_source(tsapi_mde_session *session, const char *root, te_string *src,
           te_string *checked)
{
    static const char * const names[] = { A64_SRC_UPPER, A64_SRC_LOWER };
    unsigned int i;

    te_string_reset(src);
    te_string_reset(checked);
    for (i = 0; i < 2; i++)
    {
        te_string_append(checked, "%s%s/%s", i == 0 ? "" : ", ", root,
                         names[i]);
        te_string_reset(src);
        te_string_append(src, "%s/%s", root, names[i]);
        if (tsapi_mde_exists(session, src->ptr))
            return true;
    }
    te_string_reset(src);
    return false;
}

/**
 * Read the string the source writes from its first .ascii or .asciz line;
 * the escapes \n \t \\ and \" are decoded, then newlines are dropped.
 *
 * @return @c true when a string was found.
 */
static inline bool
a64_expected(tsapi_mde_session *session, const char *src, char *out,
             size_t len)
{
    tsapi_mde_sh_result sh = TSAPI_MDE_SH_RESULT_INIT;
    char                raw[512];
    const char         *p;
    size_t              n = 0;
    bool                ok = false;

    out[0] = '\0';
    if (tsapi_mde_sh(session, 30000, &sh, "grep -m1 -E "
                     "'^[[:space:]]*\\.(ascii|asciz)[[:space:]]' '%s'",
                     src) == 0 && tsapi_mde_sh_ok(&sh))
    {
        p = strchr(te_string_value(&sh.out), '"');
        if (p != NULL)
        {
            for (p++; *p != '\0' && *p != '"' && n + 1 < sizeof(raw); p++)
            {
                if (*p == '\\' && p[1] != '\0')
                {
                    p++;
                    raw[n++] = *p == 'n' ? '\n' : *p == 't' ? '\t' : *p;
                }
                else
                    raw[n++] = *p;
            }
            raw[n] = '\0';
            if (*p == '"')
            {
                rv_flatten(raw, out, len);
                ok = out[0] != '\0';
            }
        }
    }
    tsapi_mde_sh_result_free(&sh);

    return ok;
}

/**
 * Read e_machine of a file through od on the agent.
 *
 * @return @c true when the file has an ELF header of a little endian ELF64.
 */
static inline bool
a64_machine(tsapi_mde_session *session, const char *path,
            unsigned int *machine)
{
    tsapi_mde_sh_result sh = TSAPI_MDE_SH_RESULT_INIT;
    unsigned int        b[20];
    const char         *p;
    int                 i;
    bool                ok = false;

    if (tsapi_mde_sh(session, 30000, &sh, "od -An -v -tu1 -N20 '%s'",
                     path) == 0 && tsapi_mde_sh_ok(&sh))
    {
        p = te_string_value(&sh.out);
        for (i = 0; i < 20; i++)
        {
            int n = 0;

            if (sscanf(p, " %u%n", &b[i], &n) != 1)
                break;
            p += n;
        }
        if (i == 20 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' &&
            b[3] == 'F' && b[4] == 2 && b[5] == 1)
        {
            *machine = b[18] | (b[19] << 8);
            ok = true;
        }
    }
    tsapi_mde_sh_result_free(&sh);

    return ok;
}

/** Whether the header of a file is that of an AArch64 ELF. */
static inline bool
a64_is_aarch64(tsapi_mde_session *session, const char *path)
{
    unsigned int m = 0;

    return a64_machine(session, path, &m) && m == A64_MACHINE;
}

/**
 * The check of a run: the program exited, with status 0, and its stdout is
 * the expected line.
 */
static inline bool
a64_run_ok(const tsapi_mde_sh_result *sh, const char *expect)
{
    char flat[512];

    if (!sh->started || sh->status.type != TAPI_JOB_STATUS_EXITED ||
        sh->status.value != 0)
        return false;
    rv_flatten(te_string_value(&sh->out), flat, sizeof(flat));
    return strcmp(flat, expect) == 0;
}

/**
 * Root of the project through the suite's variable; fails the test with the
 * source-missing verdict when it is not set.
 */
#define A64_ROOT_OR_FAIL(_root, _hid) \
    do {                                                                  \
        (_root) = tsapi_mde_src();                                        \
        if ((_root) == NULL)                                              \
            TEST_VERDICT(A64_MISSING " (" _hid "): TE_TS_MDE_SRC is "     \
                         "not set; paths: " A64_SRC_UPPER ", "            \
                         A64_SRC_LOWER);                                  \
    } while (0)

#endif /* __ARM64_COMMON_H__ */
