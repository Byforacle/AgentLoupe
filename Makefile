# SPDX-License-Identifier: Apache-2.0
# Build the AgentLoupe collector (Linux x86_64).
#
#   make              build ./agentloupe-collector against the system libbpf
#   make static       build ./agentloupe-collector-static (fully static, for releases)
#   make clean

CLANG ?= clang
BPFTOOL ?= bpftool
CC ?= gcc
PKG_CONFIG ?= pkg-config

OUT := .output
SRC := bpf
VMLINUX := /sys/kernel/btf/vmlinux

BPF_HEADERS := $(SRC)/agentloupe.h $(SRC)/collector_stats.bpf.h
USER_HEADERS := $(SRC)/agentloupe.h $(SRC)/collector_stats.h $(SRC)/proc_util.h

CFLAGS ?= -g -O2 -Wall
CPPFLAGS += -I$(OUT) -I$(SRC)
LDLIBS ?= $(shell $(PKG_CONFIG) --libs libbpf)
STATIC_LDLIBS ?= $(shell $(PKG_CONFIG) --static --libs libbpf)

# clang -target bpf does not search the host's system include directories;
# pass them explicitly so <bpf/bpf_helpers.h> from libbpf-dev resolves.
BPF_SYS_INCLUDES ?= $(shell $(CLANG) -v -E - </dev/null 2>&1 \
	| sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }')
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_x86 -mllvm -bpf-stack-size=8192

.PHONY: all static verify-static clean

all: agentloupe-collector

$(OUT):
	mkdir -p $@

$(OUT)/vmlinux.h: | $(OUT)
	$(BPFTOOL) btf dump file $(VMLINUX) format c > $@

$(OUT)/agentloupe.bpf.o: $(SRC)/agentloupe.bpf.c $(BPF_HEADERS) $(OUT)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -I$(OUT) -I$(SRC) $(BPF_SYS_INCLUDES) -c $< -o $(OUT)/agentloupe.raw.bpf.o
	$(BPFTOOL) gen object $@ $(OUT)/agentloupe.raw.bpf.o

$(OUT)/agentloupe.skel.h: $(OUT)/agentloupe.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(OUT)/agentloupe.o: $(SRC)/agentloupe.c $(USER_HEADERS) $(OUT)/agentloupe.skel.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

agentloupe-collector: $(OUT)/agentloupe.o
	$(CC) $(CFLAGS) $(LDFLAGS) $^ $(LDLIBS) -o $@

# The BPF object is embedded in the skeleton, so the static binary only needs
# a BTF-enabled kernel on the target host.
agentloupe-collector-static: $(OUT)/agentloupe.o
	$(CC) $(CFLAGS) $(LDFLAGS) -static $^ $(STATIC_LDLIBS) -o $@

static: agentloupe-collector-static

verify-static: agentloupe-collector-static
	./scripts/verify_static.sh $<

clean:
	rm -rf $(OUT) agentloupe-collector agentloupe-collector-static

.DELETE_ON_ERROR:
.SECONDARY:
