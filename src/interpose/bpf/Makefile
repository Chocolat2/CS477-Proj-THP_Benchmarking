# bpf_fault variant of the interposer: build/interpose/libthp_interpose_bpf.so
#   make -C src/interpose/bpf KDIR=<bpf_fault kernel tree, built>      (default: ~/benchmarks/bpf-fault-kernel/linux)
# libbpf and bpftool come from the kernel tree (they carry the bpf_fault API: bpf_map__attach_fault_ops,
# bpf_link__fault_register/unregister); vmlinux.h is generated from that tree's vmlinux BTF, so
# this builds on any kernel, but the library only works when running the bpf_fault kernel.
project_root := $(abspath ../../..)
out := $(project_root)/build/interpose/bpf
KDIR ?= $(HOME)/benchmarks/bpf-fault-kernel/linux
CC ?= cc
CLANG ?= clang
CFLAGS ?= -O2 -g -std=gnu11 -Wall -Wextra

LIBBPF_A := $(out)/libbpf/libbpf.a
BPFTOOL := $(out)/bpftool/bpftool
INC := $(out)/include

.PHONY: all
all: $(project_root)/build/interpose/libthp_interpose_bpf.so $(out)/pop_bench

# Sub-makes run without our MAKEFLAGS: a -B here would make bpftool's Makefile relink (and, on
# failure, delete) the kernel tree's vmlinux.
$(LIBBPF_A):
	mkdir -p $(out)/libbpf $(INC)
	env -u MAKEFLAGS -u MFLAGS $(MAKE) -C $(KDIR)/tools/lib/bpf OUTPUT=$(out)/libbpf/ BUILD_STATIC_ONLY=1 EXTRA_CFLAGS=-fPIC \
		DESTDIR=$(out) prefix= INCLUDEDIR=/include LIBDIR=/libbpf install_headers $(out)/libbpf/libbpf.a

$(BPFTOOL):
	mkdir -p $(out)/bpftool
	env -u MAKEFLAGS -u MFLAGS $(MAKE) -C $(KDIR)/tools/bpf/bpftool OUTPUT=$(out)/bpftool/

# The kernel tree's vmlinux is an input only: an empty rule keeps make (even make -B) from trying to
# "build" it with its implicit link rule, which deletes it when the link fails.
$(KDIR)/vmlinux: ;

$(out)/vmlinux.h: $(KDIR)/vmlinux $(BPFTOOL)
	$(BPFTOOL) btf dump file $(KDIR)/vmlinux format c > $@

$(out)/thp_bpf.bpf.o: thp_bpf.bpf.c $(out)/vmlinux.h $(LIBBPF_A)
	$(CLANG) -O2 -g -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 -I$(out) -I$(INC) -c $< -o $@

$(out)/thp_bpf.skel.h: $(out)/thp_bpf.bpf.o $(BPFTOOL)
	$(BPFTOOL) gen skeleton $< name thp_bpf > $@

$(project_root)/build/interpose/libthp_interpose_bpf.so: ../thp_interpose.c thp_bpf_backend.c $(out)/thp_bpf.skel.h $(LIBBPF_A)
	$(CC) $(CFLAGS) -fPIC -shared -pthread -Wl,-Bsymbolic-functions -DTHP_INTERPOSE_BPF \
		-I$(project_root)/src -I$(out) -I$(INC) ../thp_interpose.c thp_bpf_backend.c \
		$(LIBBPF_A) -lelf -lz -ldl -o $@

# Population microbenchmark (no BPF inside; run it under either interposer or none).
$(out)/pop_bench: pop_bench.c
	$(CC) -O2 -g -std=gnu11 -Wall -pthread $< -o $@
