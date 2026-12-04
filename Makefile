# SPDX-FileCopyrightText: 2026 UNSW
#
# SPDX-License-Identifier: BSD-2-Clause

CLANG_FORMAT ?= clang-format
CLANG_TIDY ?= clang-tidy
STYLE_GOALS := format format-check

LIBTRUSTEDLO_PATH ?= $(CURDIR)
MICROKIT_BOARD ?= qemu_virt_aarch64
MICROKIT_CONFIG ?= debug
CPU ?= cortex-a53
TARGET ?= aarch64-none-elf
LLVM ?= 1
# Build the loader with the CakeML Pancake compiler when requested.
# See https://github.com/CakeML/cakeml/blob/pan_howto/pancake/how-to.md
TXLO_PANCAKE ?= 0
TXLO_PROFILE ?= 0
PANCAKE_COMPILER ?= cake
PANCAKE_CPP ?= cpp

ifeq ($(filter $(STYLE_GOALS),$(MAKECMDGOALS)),)
ifndef MICROKIT_SDK
$(error MICROKIT_SDK is not set)
endif

ifndef BUILD_DIR
$(error BUILD_DIR is not set)
endif
endif

LIBTRUSTEDLO_PATH ?= $(CURDIR)
.DEFAULT_GOAL := all

BOARD_DIR := \
	$(MICROKIT_SDK)/board/$(MICROKIT_BOARD)/$(MICROKIT_CONFIG)

REUSE ?= reuse

ifdef LLVM
CC := clang
LD := ld.lld
AR := llvm-ar

ARCH_CFLAGS := \
    -target $(TARGET) \
    -Wno-unused-command-line-argument

ARCH_LDFLAGS :=
else
ifndef TOOLCHAIN
$(error TOOLCHAIN must be specified for a non-LLVM build)
endif

CC := $(TOOLCHAIN)-gcc
LD := $(TOOLCHAIN)-ld
AR := $(TOOLCHAIN)-ar

ARCH_CFLAGS :=
ARCH_LDFLAGS :=
endif

# Keep PT_LOAD segments aligned to small pages instead of the default
# maximum page size set by the linker. This avoids padding the
# trusted-loader and trampoline ELF images with unused alignment gaps.
# GNU ld: https://sourceware.org/binutils/docs/ld/Options.html
# See: -z max-page-size=value
ARCH_LDFLAGS += -z max-page-size=0x1000

export CC
export LD
export AR
export ARCH_CFLAGS
export ARCH_LDFLAGS
export BOARD_DIR
export BUILD_DIR
export LIBTRUSTEDLO_PATH

LIB_BUILD_DIR := $(BUILD_DIR)/libtrustedlo
CFG_GEN_DIR := $(LIB_BUILD_DIR)/generated

ifeq ($(TXLO_PANCAKE),1)
ifneq ($(findstring aarch64,$(TARGET)),)
PANCAKE_TARGET := arm8
else ifneq ($(findstring x86_64,$(TARGET)),)
PANCAKE_TARGET := x64
else
$(error Unsupported Pancake target for TARGET=$(TARGET))
endif

PANCAKE_FLAGS := --pancake --target=$(PANCAKE_TARGET) --main_return=true
PNK_ARGS_HDR := $(LIBTRUSTEDLO_PATH)/loader/pancake_args.h
PNK_MEM_SRC := $(LIBTRUSTEDLO_PATH)/src/pancake/memory.pnk
PNK_ELF_SRC := $(LIBTRUSTEDLO_PATH)/src/pancake/elf_load.pnk
PNK_CLIENT_SRC := $(LIBTRUSTEDLO_PATH)/src/pancake/client_load.pnk
PNK_CONTEXT_SRC := $(LIBTRUSTEDLO_PATH)/src/pancake/context_switch.pnk
PNK_XRT_SRC := $(LIBTRUSTEDLO_PATH)/src/pancake/xrt.pnk
PANCAKE_SELF_LOAD_SRC := $(LIBTRUSTEDLO_PATH)/loader/self_load.pnk
PANCAKE_SELF_LOAD_PREP := $(LIB_BUILD_DIR)/self_load_pancake.pnk
PANCAKE_SELF_LOAD_ASM := $(LIB_BUILD_DIR)/self_load_pancake.S
PANCAKE_SELF_LOAD_OBJ := $(LIB_BUILD_DIR)/self_load_pancake.o
endif

ifeq ($(findstring aarch64,$(TARGET)),aarch64)
TSLDR_MEM_ARCH := aarch64
else ifeq ($(findstring x86_64,$(TARGET)),x86_64)
TSLDR_MEM_ARCH := x86_64
else
$(error Unsupported TARGET '$(TARGET)' for trusted loader memory routines)
endif

TSLDR_MEM_DIR := $(LIBTRUSTEDLO_PATH)/src/memory/$(TSLDR_MEM_ARCH)
TSLDR_MEM_OBJS := \
	$(LIB_BUILD_DIR)/memcpy.o \
	$(LIB_BUILD_DIR)/memset.o

LIBTRUSTEDLO := $(LIB_BUILD_DIR)/libtrustedlo.a
LIB_SRC_DIR := $(LIBTRUSTEDLO_PATH)/src

TRAMPOLINE_ELF := \
	$(LIB_BUILD_DIR)/trampoline.elf

LOADER_ELF := \
	$(LIB_BUILD_DIR)/protocon.elf

LIB_SOURCES := \
	trustedlo_cfuncs.c \
	trustedlo_mfuncs.c \
	cap.c \
	xrt.c \
	miscutils.c \
	memory.c \
	mktsymb.c

ifeq ($(TXLO_PANCAKE),1)
LIB_SOURCES += caputil_ffi.c
endif

LIB_OBJECTS := \
	$(patsubst %.c,$(LIB_BUILD_DIR)/%.o,$(LIB_SOURCES))

# Additional compiler options for the sources archived into libtrustedlo.a.
# Embedders use this to match constraints imposed by the component that links
# the library. For example, a Microkit PD that does not save FP/SIMD state can
# build the library with:
#
#     make TXLO_EXTRA_CFLAGS=-mgeneral-regs-only ...
#
LIB_CFLAGS := \
	$(ARCH_CFLAGS) \
	-DTXLO_PANCAKE=$(TXLO_PANCAKE) \
	-DTXLO_PROFILE=$(TXLO_PROFILE) \
	$(TXLO_EXTRA_CFLAGS) \
	-ffreestanding \
	-fno-builtin \
	-fno-stack-protector \
	-O3 \
	-g \
	-Wall \
	-Werror \
	-I$(CFG_GEN_DIR) \
	-I$(BOARD_DIR)/include \
	-I$(LIBTRUSTEDLO_PATH)/include

# ========================================================
# Generated VM layout
# ========================================================

VM_LAYOUT_CONFIG ?= \
	$(LIBTRUSTEDLO_PATH)/config/vm_layout.py

VM_LAYOUT_GEN := \
	$(LIBTRUSTEDLO_PATH)/tools/gen_vm_layout.py

VM_LAYOUT_HEADER := \
    $(CFG_GEN_DIR)/tsldr_vm_layout.h

VM_LAYOUT_LINKER_SCRIPT := \
    $(CFG_GEN_DIR)/tsldr_vm_layout.ld

export CFG_GEN_DIR
export VM_LAYOUT_HEADER
export VM_LAYOUT_LINKER_SCRIPT
export TSLDR_MEM_OBJS

$(VM_LAYOUT_HEADER): $(VM_LAYOUT_CONFIG) $(VM_LAYOUT_GEN)
	@mkdir -p $(dir $@)
	python3 -B $(VM_LAYOUT_GEN) \
	    --config $(VM_LAYOUT_CONFIG) \
	    --header-output $@

$(VM_LAYOUT_LINKER_SCRIPT): $(VM_LAYOUT_CONFIG) $(VM_LAYOUT_GEN)
	@mkdir -p $(dir $@)
	python3 -B $(VM_LAYOUT_GEN) \
	    --config $(VM_LAYOUT_CONFIG) \
	    --linker-output $@

.PHONY: header
header: $(VM_LAYOUT_HEADER) $(VM_LAYOUT_LINKER_SCRIPT)

include $(LIBTRUSTEDLO_PATH)/trampoline/tp.mk


LICENSE_C_FILES := \
	$(wildcard src/*.c) \
	$(wildcard include/*.h) \
	$(wildcard loader/*.c) \
	$(wildcard trampoline/*.c)

license-annotate-c:
	$(REUSE) annotate --style=c --multi-line \
		--copyright="UNSW" --year=2026 \
		--license=BSD-2-Clause $(LICENSE_C_FILES)

LICENSE_FILES := $(shell git ls-files \
	'*.py' \
	'*.mk' \
	'Makefile' \
	'.clang-format' \
	'.gitignore' \
	'.github/*.yml' \
	'.github/**/*.yml' \
	'.localtest/*.sh')

license-annotate-others:
	$(REUSE) annotate \
		--copyright="UNSW" --year=2026 \
		--license=BSD-2-Clause \
		--skip-unrecognised \
		$(LICENSE_FILES)

license-check:
	$(REUSE) lint

license-annotate: license-annotate-c license-annotate-others

.PHONY: all library trampoline loader clean format format-check tidy \
	license-check license-annotate license-annotate-c license-annotate-others

all: trampoline library loader

library: $(LIBTRUSTEDLO)

$(LIB_BUILD_DIR):
	@mkdir -p $@

$(LIB_BUILD_DIR)/%.o: $(LIB_SRC_DIR)/%.c  $(VM_LAYOUT_HEADER)
	@mkdir -p $(dir $@)
	$(CC) $(LIB_CFLAGS) -c $< -o $@

$(LIB_BUILD_DIR)/trustedlo_cfuncs.o $(LIB_BUILD_DIR)/xrt.o: \
	$(LIBTRUSTEDLO_PATH)/include/txloprofile.h

$(LIB_BUILD_DIR)/%.o: $(TSLDR_MEM_DIR)/%.S
	@mkdir -p $(dir $@)
	$(CC) $(ARCH_CFLAGS) -I$(TSLDR_MEM_DIR) -c $< -o $@

ifeq ($(TXLO_PANCAKE),1)
$(PANCAKE_SELF_LOAD_PREP): $(PANCAKE_SELF_LOAD_SRC) $(PNK_ARGS_HDR) \
	$(PNK_MEM_SRC) $(PNK_ELF_SRC) $(PNK_CLIENT_SRC) $(PNK_XRT_SRC) \
	$(PNK_CONTEXT_SRC) $(LIBTRUSTEDLO_PATH)/include/txloprofile.h | $(LIB_BUILD_DIR)
	$(PANCAKE_CPP) -P -DTXLO_PROFILE=$(TXLO_PROFILE) \
		-I$(LIBTRUSTEDLO_PATH)/loader -I$(LIBTRUSTEDLO_PATH)/include \
		-include $(PNK_MEM_SRC) -include $(PNK_ELF_SRC) \
		-include $(PNK_CLIENT_SRC) -include $(PNK_XRT_SRC) \
		-include $(PNK_CONTEXT_SRC) $< > $@

$(PANCAKE_SELF_LOAD_ASM): $(PANCAKE_SELF_LOAD_PREP)
	$(PANCAKE_COMPILER) $(PANCAKE_FLAGS) < $< > $@

$(PANCAKE_SELF_LOAD_OBJ): $(PANCAKE_SELF_LOAD_ASM)
	$(CC) $(ARCH_CFLAGS) -c $< -o $@
endif

$(LIBTRUSTEDLO): $(LIB_OBJECTS) $(TSLDR_MEM_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

include $(LIBTRUSTEDLO_PATH)/loader/ld.mk

FORMAT_FILES := \
	$(addprefix $(LIB_SRC_DIR)/,$(LIB_SOURCES)) \
	$(wildcard $(LIBTRUSTEDLO_PATH)/include/*.h) \
	$(TRAMPOLINE_SRC) \
	$(TSLDR_LD_SRC)

format:
	$(CLANG_FORMAT) -i $(FORMAT_FILES)

format-check:
	$(CLANG_FORMAT) --dry-run --Werror $(FORMAT_FILES)

tidy: $(VM_LAYOUT_HEADER)
	$(CLANG_TIDY) \
		$(addprefix $(LIB_SRC_DIR)/,$(LIB_SOURCES)) \
		-- $(LIB_CFLAGS)
	$(CLANG_TIDY) $(TRAMPOLINE_SRC) -- $(TRAMPOLINE_CFLAGS)
	$(CLANG_TIDY) $(TSLDR_LD_SRC) -- $(TSLDR_LD_CFLAGS)


clean:
	rm -rf $(LIB_BUILD_DIR)
