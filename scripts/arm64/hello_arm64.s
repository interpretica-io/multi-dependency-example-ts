// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 midair <midair@localhost>
//
// AArch64 Linux example without libc: write(1, msg, len), exit(0).

        .equ    SYS_write, 64
        .equ    SYS_exit, 93

        .section .rodata
msg:    .ascii  "Hello from arm64\n"
        .equ    msglen, . - msg

        .text
        .global _start
_start:
        mov     x0, #1
        adr     x1, msg
        mov     x2, #msglen
        mov     x8, #SYS_write
        svc     #0
        mov     x0, #0
        mov     x8, #SYS_exit
        svc     #0
