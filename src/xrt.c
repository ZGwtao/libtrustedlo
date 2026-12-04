/*
 * SPDX-FileCopyrightText: 2026 UNSW
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <txloxrt.h>
#include <txloprofile.h>
#include <txlocap.h>
#include <txlodlg.h>
#include <miscutils.h>
#include <libtrustedlo.h>

/* once uncomment this, you will map all frames one by one */
// #undef CONFIG_BATCHING_MAP

bool trustedlo_xrt_util_check_mapping(seL4_Word vaddr, void *txlo_info, seL4_Word *cookie)
{
    const dlg_delegator_t *info = txlo_info;

    const dlg_resource_t *resource =
        trustedlo_xrt_util_find_resource(info, DLG_RESOURCE_MEMORY_REGION, vaddr);
    if (!resource) {
        return false;
    }
    *cookie = (seL4_Word)resource;
    return true;
}

bool trustedlo_xrt_util_check_notification(seL4_Word ntfn, void *txlo_info)
{
    const dlg_delegator_t *info = txlo_info;
    return trustedlo_xrt_util_find_resource(info, DLG_RESOURCE_CHANNEL_NOTIFY, ntfn) != NULL;
}

bool trustedlo_xrt_util_check_ppc(seL4_Word ppc, void *txlo_info)
{
    const dlg_delegator_t *info = txlo_info;
    return trustedlo_xrt_util_find_resource(info, DLG_RESOURCE_CHANNEL_PPC, ppc) != NULL;
}

bool trustedlo_xrt_util_check_irq(seL4_Word irq, void *txlo_info)
{
    return false;
}

bool trustedlo_xrt_util_check_ioport(seL4_Word ioport, void *txlo_info)
{
    const dlg_delegator_t *info = txlo_info;
    return trustedlo_xrt_util_find_resource(info, DLG_RESOURCE_IOPORT, ioport) != NULL;
}

#define XRT_REVOKE(plural, singular, field, check_fn, revoke_fn, restore_fn)                       \
    void trustedlo_xrt_util_revoke_##plural(void *data, void *txlo_info)                           \
    {                                                                                              \
        trustedlo_ctxt_t *ctxt = (trustedlo_ctxt_t *)data;                                         \
        for (seL4_Word id = 0; id < MICROKIT_MAX_CHANNELS; id++) {                                 \
            if (ctxt->field[id] != XRT_STATE_USED) {                                               \
                continue;                                                                          \
            }                                                                                      \
            if (!check_fn(id, txlo_info)) {                                                        \
                continue;                                                                          \
            }                                                                                      \
            revoke_fn(id);                                                                         \
            ctxt->field[id] = XRT_STATE_UNSET;                                                     \
        }                                                                                          \
    }

#define XRT_RESTORE(plural, singular, field, check_fn, revoke_fn, restore_fn)                      \
    void trustedlo_xrt_util_restore_##plural(void *data, void *txlo_info)                          \
    {                                                                                              \
        trustedlo_ctxt_t *ctxt = (trustedlo_ctxt_t *)data;                                         \
        for (seL4_Word id = 0; id < MICROKIT_MAX_CHANNELS; id++) {                                 \
            xrt_state_t *state = &ctxt->field[id];                                                 \
            if (*state == XRT_STATE_KEEP) {                                                        \
                *state = XRT_STATE_USED;                                                           \
                continue;                                                                          \
            }                                                                                      \
            if (*state == XRT_STATE_UNSET) {                                                       \
                continue;                                                                          \
            }                                                                                      \
            if (!check_fn(id, txlo_info)) {                                                        \
                continue;                                                                          \
            }                                                                                      \
            restore_fn(id);                                                                        \
            *state = XRT_STATE_USED;                                                               \
        }                                                                                          \
    }

#define XRTS_DEF(X)                                                                                \
    X(notifications,                                                                               \
      notification,                                                                                \
      allowed_notifications,                                                                       \
      trustedlo_xrt_util_check_notification,                                                       \
      trustedlo_cap_util_revoke_notification_cap,                                                  \
      trustedlo_cap_util_restore_notification_cap)                                                 \
                                                                                                   \
    X(ppcs,                                                                                        \
      ppc,                                                                                         \
      allowed_ppcs,                                                                                \
      trustedlo_xrt_util_check_ppc,                                                                \
      trustedlo_cap_util_revoke_ppc_cap,                                                           \
      trustedlo_cap_util_restore_ppc_cap)                                                          \
                                                                                                   \
    X(irqs,                                                                                        \
      irq,                                                                                         \
      allowed_irqs,                                                                                \
      trustedlo_xrt_util_check_irq,                                                                \
      trustedlo_cap_util_revoke_irq_cap,                                                           \
      trustedlo_cap_util_restore_irq_cap)

XRTS_DEF(XRT_REVOKE)
XRTS_DEF(XRT_RESTORE)

void trustedlo_xrt_util_restore_mappings(void *data)
{
    trustedlo_ctxt_t *ctxt = (trustedlo_ctxt_t *)data;

    trustedlo_cap_util_pd_grant_vspace_access();

    for (seL4_Word i = 0; i < ctxt->allowed_mappings.mapping_count; i++) {
        if (ctxt->allowed_mappings.mapping_state[i] == XRT_STATE_KEEP) {
            ctxt->allowed_mappings.mapping_state[i] = XRT_STATE_USED;
            continue;
        }
        if (ctxt->allowed_mappings.mapping_state[i] == XRT_STATE_UNSET) {
            continue;
        }

        const dlg_resource_t *m = (const dlg_resource_t *)ctxt->allowed_mappings.mapping_data[i];
        TSLDR_ASSERT(m->kind == DLG_RESOURCE_MEMORY_REGION);

        seL4_Word page = m->slot;
        seL4_Word vaddr = m->arg0;
        seL4_Word page_num = m->cap_count;

        seL4_CapRights_t rights = seL4_AllRights;

#if defined(CONFIG_BATCHING_MAP)
        trustedlo_cap_util_pd_grant_page_access(page, vaddr, rights, 0, page_num);
#else
        for (seL4_Word j = 0; j < page_num; j++) {
            trustedlo_cap_util_pd_grant_page_access(page + j, vaddr + j * page_size, rights, 0, 1);
        }
#endif

        ctxt->allowed_mappings.mapping_state[i] = XRT_STATE_USED;
        TSLDR_DBG_PRINT(LIB_NAME_MACRO "restore mapping '%d' at vaddr '%x'\n", page, vaddr);
    }

    trustedlo_cap_util_pd_revoke_vspace_access();
}

void trustedlo_xrt_util_revoke_mappings(void *data)
{
    trustedlo_ctxt_t *ctxt = (trustedlo_ctxt_t *)data;

    trustedlo_cap_util_pd_grant_vspace_access();

    for (seL4_Word i = 0; i < ctxt->allowed_mappings.mapping_count; i++) {
        if (ctxt->allowed_mappings.mapping_state[i] != XRT_STATE_USED) {
            continue;
        }

        const dlg_resource_t *m = (const dlg_resource_t *)ctxt->allowed_mappings.mapping_data[i];

#if defined(CONFIG_BATCHING_MAP)
        trustedlo_cap_util_pd_revoke_page_access(m->slot, m->cap_count);
#else
        for (seL4_Word j = 0; j < m->cap_count; ++j) {
            trustedlo_cap_util_pd_revoke_page_access(m->slot + j, 1);
        }
#endif

        ctxt->allowed_mappings.mapping_state[i] = XRT_STATE_UNSET;

        TSLDR_DBG_PRINT(LIB_NAME_MACRO "revoke mapping '%d' at vaddr '%x'\n", m->slot, m->arg0);
    }
    trustedlo_cap_util_pd_revoke_vspace_access();
}

void trustedlo_xrt_util_encode_xrts(void *base, const void *src)
{
    xrt_entry_t *xrt_entry_list = base;
    const trustedlo_xrtreq_t *req_xrt_list = src;

    for (uint64_t i = 0; i < req_xrt_list->num_req_notifications; ++i) {
        xrt_entry_list->type = XRT_TYPE_NTFN;
        xrt_entry_list->data = req_xrt_list->notifications[i];
        xrt_entry_list++;
    }
    for (uint64_t i = 0; i < req_xrt_list->num_req_ppcs; ++i) {
        xrt_entry_list->type = XRT_TYPE_PPC;
        xrt_entry_list->data = req_xrt_list->ppcs[i];
        xrt_entry_list++;
    }
    for (uint64_t i = 0; i < req_xrt_list->num_req_irqs; ++i) {
        xrt_entry_list->type = XRT_TYPE_IRQ;
        xrt_entry_list->data = req_xrt_list->irqs[i];
        xrt_entry_list++;
    }
    for (uint64_t i = 0; i < req_xrt_list->num_req_ioports; ++i) {
        xrt_entry_list->type = XRT_TYPE_IOPORT;
        xrt_entry_list->data = req_xrt_list->ioports[i];
        xrt_entry_list++;
    }
    for (uint64_t i = 0; i < req_xrt_list->num_req_mappings; ++i) {
        xrt_entry_list->type = XRT_TYPE_MEMORY;
        xrt_entry_list->data = req_xrt_list->mappings[i];
        xrt_entry_list++;
    }
}

static inline seL4_Error
trustedlo_acrt_workerfunc(trustedlo_ctxt_t *ctxt, void *txlo_info, xrt_entry_t *xrt_entry)
{
    switch (xrt_entry->type) {
    case XRT_TYPE_NTFN: {
        TSLDR_ASSERT(xrt_entry->data < MICROKIT_MAX_CHANNELS);
        TSLDR_ASSERT(trustedlo_xrt_util_check_notification(xrt_entry->data, txlo_info));
        trustedlo_ctxt_allow__ntfn(ctxt, xrt_entry);
        break;
    }
    case XRT_TYPE_PPC: {
        TSLDR_ASSERT(xrt_entry->data < MICROKIT_MAX_CHANNELS);
        TSLDR_ASSERT(trustedlo_xrt_util_check_ppc(xrt_entry->data, txlo_info));
        trustedlo_ctxt_allow__ppcs(ctxt, xrt_entry);
        break;
    }
    case XRT_TYPE_IRQ: {
        TSLDR_ASSERT(xrt_entry->data < MICROKIT_MAX_CHANNELS);
        TSLDR_ASSERT(trustedlo_xrt_util_check_irq(xrt_entry->data, txlo_info));
        trustedlo_ctxt_allow__irq(ctxt, xrt_entry);
        break;
    }
    case XRT_TYPE_IOPORT: {
        TSLDR_ASSERT(xrt_entry->data < MICROKIT_MAX_CHANNELS);
        TSLDR_ASSERT(trustedlo_xrt_util_check_ioport(xrt_entry->data, txlo_info));
        trustedlo_ctxt_allow__ioport(ctxt, xrt_entry);
        break;
    }
    case XRT_TYPE_MEMORY: {
        /* Mapping requests are reconciled as a set before this pass. */
        break;
    }
    default:
        return -1;
    }
    return seL4_NoError;
}

static seL4_Error trustedlo_xrt_util_reconcile_mappings(void *context,
                                                        void *txlo_info,
                                                        void *xrt_req_header)
{
    trustedlo_ctxt_t *ctxt = context;
    const trustedlo_xrtreq_header_t *header = xrt_req_header;
    const xrt_entry_t *entries =
        (const xrt_entry_t *)((const char *)header + header->serialised_offset);
    uint64_t old_count = ctxt->allowed_mappings.mapping_count;

    /* Mark old mappings that are present in the new request so revoke keeps them. */
    for (uint64_t i = 0; i < old_count; ++i) {
        if (ctxt->allowed_mappings.mapping_state[i] != XRT_STATE_USED) {
            continue;
        }
        for (uint64_t j = 0; j < header->total_num; ++j) {
            seL4_Word cookie;

            if (entries[j].type != XRT_TYPE_MEMORY) {
                continue;
            }
            TSLDR_ASSERT(
                trustedlo_xrt_util_check_mapping(entries[j].data, txlo_info, &cookie));
            if (ctxt->allowed_mappings.mapping_data[i] == cookie) {
                ctxt->allowed_mappings.mapping_state[i] = XRT_STATE_KEEP;
                break;
            }
        }
    }

    /* This removes only old mappings not present in the new request. */
    trustedlo_xrt_util_revoke_mappings(ctxt);

    /* Compact kept mappings in place before appending newly requested mappings. */
    uint64_t next = 0;
    for (uint64_t i = 0; i < old_count; ++i) {
        if (ctxt->allowed_mappings.mapping_state[i] == XRT_STATE_KEEP) {
            ctxt->allowed_mappings.mapping_data[next] = ctxt->allowed_mappings.mapping_data[i];
            ctxt->allowed_mappings.mapping_state[next] = XRT_STATE_KEEP;
            next++;
        }
    }

    for (uint64_t i = 0; i < header->total_num; ++i) {
        seL4_Word cookie;
        bool already_kept = false;

        if (entries[i].type != XRT_TYPE_MEMORY) {
            continue;
        }
        TSLDR_ASSERT(trustedlo_xrt_util_check_mapping(entries[i].data, txlo_info, &cookie));
        for (uint64_t j = 0; j < next; ++j) {
            if (ctxt->allowed_mappings.mapping_data[j] == cookie) {
                already_kept = true;
                break;
            }
        }
        if (!already_kept) {
            TSLDR_ASSERT(next < MICROKIT_MAX_CHANNELS);
            ctxt->allowed_mappings.mapping_data[next] = cookie;
            ctxt->allowed_mappings.mapping_state[next] = XRT_STATE_ALLOWED;
            next++;
        }
    }
    for (uint64_t i = next; i < old_count; ++i) {
        ctxt->allowed_mappings.mapping_data[i] = 0;
        ctxt->allowed_mappings.mapping_state[i] = XRT_STATE_UNSET;
    }
    ctxt->allowed_mappings.mapping_count = next;

    return seL4_NoError;
}

seL4_Error trustedlo_xrt_util_populate_xrts(void *context, void *txlo_info, void *xrt_req_header)
{
    trustedlo_ctxt_t *ctxt = context;
    const trustedlo_xrtreq_header_t *header = xrt_req_header;
    xrt_entry_t *xrt_entry_list = NULL;
    uint64_t xrt_entry_num;

    /* Mappings are compact cookie lists, so reconcile them by identity first. */
    TRY_OR_RETURN_ERROR(
        trustedlo_xrt_util_reconcile_mappings(context, txlo_info, xrt_req_header));
    TXLO_MARK(TXLO_MARK_CONTEXT_RECONCILED);

    xrt_entry_num = header->total_num;
    xrt_entry_list = (xrt_entry_t *)((char *)(header) + (header->serialised_offset));
    /* todo: check xrt region size */

    for (uint64_t i = 0; i < xrt_entry_num; i++) {
        TRY_OR_RETURN_ERROR(trustedlo_acrt_workerfunc(ctxt, txlo_info, &xrt_entry_list[i]));
    }
    return seL4_NoError;
}

seL4_Error trustedlo_xrt_util_parse_xrt_header(void *xrt_req_header)
{
    const trustedlo_xrtreq_header_t *header = xrt_req_header;
    if (!header) {
        microkit_dbg_puts(TSLDR_ERR_PRINT_MACRO);
        microkit_dbg_puts(__func__);
        microkit_dbg_puts(": invalid pointer given\n");
        return -1;
    }
    TSLDR_DBG_PRINT(LIB_NAME_MACRO "number of xrts checked '%d'\n", header->total_num);
    if (header->total_num > MAX_XRT_NUM) {
        microkit_dbg_puts(TSLDR_ERR_PRINT_MACRO);
        microkit_dbg_puts(__func__);
        microkit_dbg_puts(": number of xrts given is too big '");
        microkit_dbg_put32(header->total_num);
        return -1;
    }
    if (header->serialised_offset < sizeof(trustedlo_xrtreq_header_t)) {
        microkit_dbg_puts(TSLDR_ERR_PRINT_MACRO);
        microkit_dbg_puts(__func__);
        microkit_dbg_puts(": invalid xrt entry list offset given\n");
        return -1;
    }
    microkit_dbg_puts(LIB_NAME_MACRO);
    microkit_dbg_puts(__func__);
    microkit_dbg_puts(": succeeded\n");

    return seL4_NoError;
}
