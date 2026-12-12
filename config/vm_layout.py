# SPDX-FileCopyrightText: 2026 UNSW
#
# SPDX-License-Identifier: BSD-2-Clause

PAGE_SIZE = 0x1000
GUARD_SIZE = PAGE_SIZE

APPLICATION_TIERS = {
    "small": (0x20000, 0x20000),
    "medium": (0x100000, 0xC0000),
    "large": (0x800000, 0x7C0000),
}

APPLICATION_IMAGE_SIZE, APPLICATION_PROGRAM_SIZE = APPLICATION_TIERS["large"]

ADDRESS_SLOT_SIZE = 0x800000

# Fixed regions.
IPC_BUFFER_BASE = 0x00100000
LOADER_PROGRAM_BASE = 0x00200000
# Includes the larger Pancake loader's PT_LOAD memory range.
LOADER_PROGRAM_SIZE = 0x20000

# Non-stack regions retain their original address slots as mappings shrink.
# A single unmapped 4 KiB guard page separates adjacent slots.
NON_STACK_BASE = LOADER_PROGRAM_BASE + ADDRESS_SLOT_SIZE

LOADER_METADATA_BASE = NON_STACK_BASE + GUARD_SIZE
LOADER_METADATA_SIZE = PAGE_SIZE

TXLO_XRT_REQ_BASE = (
    LOADER_METADATA_BASE
    + LOADER_METADATA_SIZE
    + GUARD_SIZE
)
TXLO_XRT_REQ_SIZE = PAGE_SIZE

TRAMPOLINE_ARGS_BASE = (
    TXLO_XRT_REQ_BASE
    + TXLO_XRT_REQ_SIZE
    + GUARD_SIZE
)
TRAMPOLINE_ARGS_SIZE = PAGE_SIZE

LOADER_CONTEXT_BASE = (
    TRAMPOLINE_ARGS_BASE
    + TRAMPOLINE_ARGS_SIZE
    + GUARD_SIZE
)
LOADER_CONTEXT_SIZE = PAGE_SIZE

TRAMPOLINE_IMAGE_BASE = (
    LOADER_CONTEXT_BASE
    + LOADER_CONTEXT_SIZE
    + GUARD_SIZE
)
TRAMPOLINE_IMAGE_SIZE = 0x8000

TRAMPOLINE_PROGRAM_BASE = (
    TRAMPOLINE_IMAGE_BASE
    + ADDRESS_SLOT_SIZE
    + GUARD_SIZE
)
TRAMPOLINE_PROGRAM_SIZE = 0x4000

CONTAINER_IMAGE_BASE = (
    TRAMPOLINE_PROGRAM_BASE
    + ADDRESS_SLOT_SIZE
    + GUARD_SIZE
)
CONTAINER_IMAGE_SIZE = APPLICATION_IMAGE_SIZE

# Application ELFs are linked at this address.
CONTAINER_PROGRAM_BASE = 0x02800000
CONTAINER_PROGRAM_SIZE = APPLICATION_PROGRAM_SIZE

assert LOADER_PROGRAM_SIZE <= ADDRESS_SLOT_SIZE
assert TRAMPOLINE_IMAGE_SIZE <= ADDRESS_SLOT_SIZE
assert TRAMPOLINE_PROGRAM_SIZE <= ADDRESS_SLOT_SIZE
assert CONTAINER_IMAGE_BASE + CONTAINER_IMAGE_SIZE + GUARD_SIZE <= CONTAINER_PROGRAM_BASE

# Stack regions live in a separate high-address range.
# Each stack mapping is also separated by one guard page.
STACK_BASE = 0x60000000

CONTAINER_STACK_BASE = STACK_BASE
CONTAINER_STACK_SIZE = 0x10000

TRAMPOLINE_STACK_BASE = (
    CONTAINER_STACK_BASE
    + CONTAINER_STACK_SIZE
    + GUARD_SIZE
)
TRAMPOLINE_STACK_SIZE = PAGE_SIZE

MICROKIT_X86_STACK_BASE = 0x7fffffffe000
MICROKIT_AARCH64_STACK_BASE = 0x0fffffff000

VM_REGIONS = [
    {
        "name": "IPC_BUFFER",
        "base": IPC_BUFFER_BASE,
        "size": PAGE_SIZE,
    },
    {
        "name": "LOADER_PROGRAM",
        "base": LOADER_PROGRAM_BASE,
        "size": LOADER_PROGRAM_SIZE,
    },
    {
        "name": "LOADER_METADATA",
        "base": LOADER_METADATA_BASE,
        "size": LOADER_METADATA_SIZE,
    },
    {
        "name": "TXLO_XRT_REQ",
        "base": TXLO_XRT_REQ_BASE,
        "size": TXLO_XRT_REQ_SIZE,
    },
    {
        "name": "TRAMPOLINE_ARGS",
        "base": TRAMPOLINE_ARGS_BASE,
        "size": TRAMPOLINE_ARGS_SIZE,
    },
    {
        "name": "LOADER_CONTEXT",
        "base": LOADER_CONTEXT_BASE,
        "size": LOADER_CONTEXT_SIZE,
    },
    {
        "name": "TRAMPOLINE_IMAGE",
        "base": TRAMPOLINE_IMAGE_BASE,
        "size": TRAMPOLINE_IMAGE_SIZE,
    },
    {
        "name": "TRAMPOLINE_PROGRAM",
        "base": TRAMPOLINE_PROGRAM_BASE,
        "size": TRAMPOLINE_PROGRAM_SIZE,
    },
    {
        "name": "CONTAINER_IMAGE",
        "base": CONTAINER_IMAGE_BASE,
        "size": CONTAINER_IMAGE_SIZE,
    },
    {
        "name": "CONTAINER_PROGRAM",
        "base": CONTAINER_PROGRAM_BASE,
        "size": CONTAINER_PROGRAM_SIZE,
    },
    {
        "name": "CONTAINER_STACK",
        "base": CONTAINER_STACK_BASE,
        "size": CONTAINER_STACK_SIZE,
    },
    {
        "name": "TRAMPOLINE_STACK",
        "base": TRAMPOLINE_STACK_BASE,
        "size": TRAMPOLINE_STACK_SIZE,
    },
    {
        "name": "MICROKIT_AARCH64_STACK",
        "base": MICROKIT_AARCH64_STACK_BASE,
        "size": PAGE_SIZE,
    },
    {
        "name": "MICROKIT_X86_STACK",
        "base": MICROKIT_X86_STACK_BASE,
        "size": PAGE_SIZE,
    },
]
