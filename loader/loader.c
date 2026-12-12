/*
 * SPDX-FileCopyrightText: 2026 UNSW
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <libtrustedlo.h>
#include <txloprofile.h>

#if TXLO_PANCAKE
#include <tsldr_vm_layout.h>
#include <txlodlg.h>

#include "pancake_args.h"

#define PANCAKE_HEAP_SIZE (10 * 1024)
#define PANCAKE_STACK_SIZE (10 * 1024)

/* These offsets are encoded in the Pancake sources. */
_Static_assert(MICROKIT_MAX_CHANNELS == 62, "Pancake channel count changed");
_Static_assert(sizeof(trustedlo_xrtreq_header_t) == 16,
               "Pancake XRT header layout changed");
_Static_assert(sizeof(xrt_entry_t) == 16, "Pancake XRT entry layout changed");
_Static_assert(offsetof(xrt_entry_t, data) == 8, "Pancake XRT entry layout changed");
_Static_assert(offsetof(trustedlo_ctxt_t, txlo_monitor_init_field.switch_count) == 8,
               "Pancake context layout changed");
_Static_assert(offsetof(trustedlo_ctxt_t, allowed_notifications) == 24,
               "Pancake context layout changed");
_Static_assert(offsetof(trustedlo_ctxt_t, allowed_ppcs) == 86,
               "Pancake context layout changed");
_Static_assert(offsetof(trustedlo_ctxt_t, allowed_irqs) == 148,
               "Pancake context layout changed");
_Static_assert(offsetof(trustedlo_ctxt_t, allowed_ioports) == 210,
               "Pancake context layout changed");
_Static_assert(offsetof(trustedlo_ctxt_t, allowed_mappings.mapping_count) == 272,
               "Pancake mapping layout changed");
_Static_assert(offsetof(trustedlo_ctxt_t, allowed_mappings.mapping_data) == 280,
               "Pancake mapping layout changed");
_Static_assert(offsetof(trustedlo_ctxt_t, allowed_mappings.mapping_state) == 776,
               "Pancake mapping layout changed");
_Static_assert(sizeof(dlg_delegator_t) == 16, "Pancake delegation layout changed");
_Static_assert(sizeof(dlg_resource_t) == 22, "Pancake delegation layout changed");
_Static_assert(offsetof(dlg_resource_t, slot) == 2,
               "Pancake delegation layout changed");
_Static_assert(offsetof(dlg_resource_t, cap_count) == 4,
               "Pancake delegation layout changed");
_Static_assert(offsetof(dlg_resource_t, arg0) == 6,
               "Pancake delegation layout changed");
_Static_assert(offsetof(protocon_image_header_t, mktsymb_offset) == 8,
               "Pancake image header layout changed");
_Static_assert(offsetof(protocon_image_header_t, elf_offset) == 24,
               "Pancake image header layout changed");
_Static_assert(offsetof(protocon_image_header_t, elf_size) == 32,
               "Pancake image header layout changed");

static unsigned char pancake_memory[PANCAKE_HEAP_SIZE + PANCAKE_STACK_SIZE]
    __attribute__((aligned(16)));

static const unsigned char pnk_mktsymb_magic[] = PROTOCON_MKTSYMB_MAGIC;
_Static_assert(sizeof(pnk_mktsymb_magic) - 1 == MKS_MAGIC_SIZE,
               "unexpected mktsymb magic size");

static const unsigned char pnk_elf_magic[] = ELFMAG;
_Static_assert(sizeof(pnk_elf_magic) - 1 == ELF_MAGIC_SIZE,
               "unexpected ELF magic size");

extern void *cml_heap;
extern void *cml_stack;
extern void *cml_stackend;
extern void cml_main(void);

static void pancake_init(void)
{
    cml_heap = pancake_memory;
    cml_stack = pancake_memory + PANCAKE_HEAP_SIZE;
    cml_stackend = pancake_memory + sizeof(pancake_memory);
}

void cml_exit(int arg)
{
    (void)arg;
    microkit_dbg_puts("libtrustedlo: unexpected Pancake exit\n");
}

void cml_err(int arg)
{
    (void)arg;
    microkit_dbg_puts("libtrustedlo: Pancake runtime error\n");
}

void cml_clear(void)
{
}

void mktxlo_self_load_entry_pancake(void)
{
    uintptr_t *args;
    trustedlo_ctxt_t *context;

    pancake_init();
    args = (uintptr_t *)cml_heap;
    context = (trustedlo_ctxt_t *)tsldr_vm_layout.loader_context.base;

    args[PNK_ARG_CLIENT_IMAGE] = tsldr_vm_layout.container_image.base;
    args[PNK_ARG_CLIENT_IMAGE_SIZE] = context->container_image_size;
    args[PNK_ARG_TRAMPO_IMAGE] = tsldr_vm_layout.trampoline_image.base;
    args[PNK_ARG_MKS_MAGIC] = (uintptr_t)pnk_mktsymb_magic;
    args[PNK_ARG_ELF_MAGIC] = (uintptr_t)pnk_elf_magic;
    args[PNK_ARG_CLIENT_PROG_BASE] = tsldr_vm_layout.container_program.base;
    args[PNK_ARG_CLIENT_PROG_VADDR] = tsldr_vm_layout.container_program.base;
    args[PNK_ARG_CLIENT_PROG_SIZE] = context->container_program_size;
    args[PNK_ARG_TRAMPO_PROG_BASE] = tsldr_vm_layout.trampoline_program.base;
    args[PNK_ARG_TRAMPO_PROG_VADDR] = tsldr_vm_layout.trampoline_program.base;
    args[PNK_ARG_TRAMPO_PROG_SIZE] = tsldr_vm_layout.trampoline_program.size;
    args[PNK_ARG_TRAMPO_IMAGE_SIZE] = tsldr_vm_layout.trampoline_image.size;
    args[PNK_ARG_TXLO_INFO] = tsldr_vm_layout.loader_metadata.base;
    args[PNK_ARG_CONTEXT] = tsldr_vm_layout.loader_context.base;
    args[PNK_ARG_XRT_REQ] = tsldr_vm_layout.txlo_xrt_req.base;

    cml_main();
}
#endif

void loader_entry(void)
{
    TXLO_MARK(TXLO_MARK_BEGIN);
#if TXLO_PANCAKE
    mktxlo_self_load_entry_pancake();
#else
    mktxlo_self_load_entry();
#endif
}
