# Build the LD_PRELOAD interposer from the project's container + handler sources.
#   make -C src/interpose            -> build/interpose/libthp_interpose.so
#   make -C src/interpose test       -> build/interpose/interpose_test
project_root := $(abspath ../..)
out := $(project_root)/build/interpose
CC ?= cc
CFLAGS ?= -O2 -g -std=gnu11 -Wall -Wextra
# The container opens userfaultfd with UFFD_USER_MODE_ONLY, which is enough for the project's
# workloads (they touch memory from user space only). An external program also lets the kernel
# write into fresh pages (read(), recv(), ...), and those kernel-mode faults are not delivered in
# that mode: the syscall fails with EFAULT. The interposer therefore builds a copy of the container
# without the flag (the project's file is not modified); it needs vm.unprivileged_userfaultfd=1.
.PHONY: all test
all: $(out)/libthp_interpose.so

SRC := thp_interpose.c $(out)/thp_container_kernelfaults.c $(project_root)/src/thp_handler.c

$(out)/thp_container_kernelfaults.c: $(project_root)/src/thp_container.c
	mkdir -p $(out)
	grep -q 'UFFD_USER_MODE_ONLY' $< && sed 's/ *| *UFFD_USER_MODE_ONLY//' $< > $@
	! grep -q 'UFFD_USER_MODE_ONLY' $@

$(out)/libthp_interpose.so: $(SRC) $(project_root)/src/thp_container.h $(project_root)/src/thp_handler.h
	mkdir -p $(out)
	$(CC) $(CFLAGS) -fPIC -shared -pthread -I$(project_root)/src $(SRC) -o $@ -ldl

$(out)/interpose_test: interpose_test.c
	mkdir -p $(out)
	$(CC) -O1 -g -std=gnu11 -Wall -pthread $< -o $@

test: $(out)/libthp_interpose.so $(out)/interpose_test
