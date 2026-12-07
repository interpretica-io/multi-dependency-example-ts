/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */

#ifndef __ARM64_COMMON_H__
#define __ARM64_COMMON_H__

#include "../riscv64/riscv64_common.h"

/** The example in the project, when it has one. */
#define A64_PROJ_SRC    "src/arm64/hello.s"
/** The example the suite carries, under the suite root. */
#define A64_SUITE_SRC   "scripts/arm64/hello_arm64.s"
/** The one line the example prints (without the newline). */
#define A64_EXPECT      "Hello from arm64"
/** e_machine of AArch64. */
#define A64_MACHINE     0xB7

/** Where the tests assemble. */
#define A64_WORK        "/tmp/mde-arm64-build"

/**
 * Find the source: the project's own, else the suite's copy.
 *
 * @param[in]  session  Session.
 * @param[in]  root     Project root on the agent.
 * @param[out] src      Path.
 *
 * @return @c false if there is none.
 */
static inline bool
a64_source(tsapi_mde_session *session, const char *root, te_string *src)
{
    const char *top = getenv("TS_TOPDIR");

    te_string_reset(src);
    te_string_append(src, "%s/" A64_PROJ_SRC, root);
    if (tsapi_mde_exists(session, src->ptr))
        return true;
    if (top == NULL || top[0] == '\0')
        return false;
    te_string_reset(src);
    te_string_append(src, "%s/" A64_SUITE_SRC, top);
    return tsapi_mde_exists(session, src->ptr);
}

/**
 * Read e_machine of a file through od on the agent.
 *
 * @param[in]  session  Session.
 * @param[in]  path     File.
 * @param[out] machine  e_machine (little endian ELF only).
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

/** Whether the printed text is exactly the expected line. */
static inline bool
a64_line_ok(const char *text, const char *expect)
{
    char flat[512];

    rv_flatten(text, flat, sizeof(flat));
    return strcmp(flat, expect) == 0;
}

#endif /* __ARM64_COMMON_H__ */
