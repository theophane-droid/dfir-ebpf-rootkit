CLANG ?= clang
CC ?= gcc
BPFTOOL ?= bpftool
VMLINUX ?= /sys/kernel/btf/vmlinux
BPF_ARCH ?= x86
MULTIARCH ?= $(shell $(CC) -print-multiarch 2>/dev/null)

CFLAGS := -g -O2 -Wall
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(BPF_ARCH) $(if $(MULTIARCH),-I/usr/include/$(MULTIARCH))

.DELETE_ON_ERROR:

all: vmlinux.h egress.bpf.o egress.skel.h loader

vmlinux.h:
	$(BPFTOOL) btf dump file $(VMLINUX) format c > vmlinux.h

egress.bpf.o: egress.bpf.c drop_rules.h vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

egress.skel.h: egress.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

loader: loader.c drop_rules.h egress.skel.h
	$(CC) $(CFLAGS) loader.c -o loader -lbpf -lelf -lz

clean:
	rm -f loader egress.bpf.o egress.skel.h vmlinux.h
