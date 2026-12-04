/*
 * SPDX-FileCopyrightText: 2026 UNSW
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

/* The record lives at the end of the loader program mapping. Trampoline
 * clears the context page before the client runs, but preserves this mapping. */
#define TXLO_PROFILE_MAGIC 0x54585052

#define TXLO_MARK_BEGIN 0
#define TXLO_MARK_VALIDATED 1
#define TXLO_MARK_CONTEXT_PARSED 2
#define TXLO_MARK_CONTEXT_RECONCILED 3
#define TXLO_MARK_CONTEXT_POPULATED 4
#define TXLO_MARK_CONTEXT_REVOKED 5
#define TXLO_MARK_CONTEXT_RESTORED 6
#define TXLO_MARK_CONTEXT 7
#define TXLO_MARK_PAYLOAD 8
#define TXLO_MARK_SYMBOLS 9
#define TXLO_MARK_TRAMPOLINE 10
#define TXLO_MARK_READY 11
#define TXLO_MARK_COUNT 12

#ifndef TXLO_PANCAKE_SOURCE
#include <stdint.h>

typedef struct {
    uint64_t magic;
    uint64_t marks[TXLO_MARK_COUNT];
} txlo_profile_t;

void txlo_profile_mark(unsigned int stage);

#if TXLO_PROFILE
#define TXLO_MARK(stage) txlo_profile_mark(stage)
#else
#define TXLO_MARK(stage) ((void)0)
#endif
#endif
