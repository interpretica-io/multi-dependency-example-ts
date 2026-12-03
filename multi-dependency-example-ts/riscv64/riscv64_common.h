/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 midair <midair@localhost> */

#ifndef __RISCV64_COMMON_H__
#define __RISCV64_COMMON_H__

/** Where the project keeps the riscv64 example, under the example root. */
#define RV_DIR      "src/asm/riscv64"
/** The source of the example. */
#define RV_SRC      RV_DIR "/hello.S"
/** The binary the project's make target produces. */
#define RV_BIN      RV_DIR "/build/hello_riscv64"
/** The one line the example prints (without the newline). */
#define RV_EXPECT   "Hello from riscv64"

/** Copy of the text with newlines and carriage returns removed. */
static inline void
rv_flatten(const char *in, char *out, size_t len)
{
    size_t n = 0;

    for (; in != NULL && *in != '\0' && n + 1 < len; in++)
        if (*in != '\n' && *in != '\r')
            out[n++] = *in;
    out[n] = '\0';
}

/** Tail of a log text, for a short verdict or log message. */
static inline const char *
rv_tail(const char *text, size_t max)
{
    size_t len = text == NULL ? 0 : strlen(text);

    return len > max ? text + (len - max) : (text == NULL ? "" : text);
}

#endif /* __RISCV64_COMMON_H__ */
