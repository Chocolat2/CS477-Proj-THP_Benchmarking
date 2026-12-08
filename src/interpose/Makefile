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
# -Bsymbolic-functions: the library's own malloc/calloc/free/mmap/pthread_create calls bind to the
# interposer's definitions even when the executable defines malloc itself (tcmalloc), so they reach
# the private arena / thread pool instead of the program's allocator.
# The copy also gets in-place placement (thp_interpose_place_at); see gen_container.py.
.PHONY: all test
all: $(out)/libthp_interpose.so

SRC := thp_interpose.c $(out)/thp_container_kernelfaults.c
# The handler is compiled on its own with signal() redirected: its SIGSEGV fallback
# (signal(SIGSEGV, SIG_DFL) for a fault it does not own) must reach the real sigaction, not the
# interposer's exported signal(), which defers SIGSEGV changes while reclaim sampling is active.
HANDLER_OBJ := $(out)/thp_handler.o

$(HANDLER_OBJ): $(project_root)/src/thp_handler.c $(project_root)/src/thp_container.h $(project_root)/src/thp_handler.h
	mkdir -p $(out)
	$(CC) $(CFLAGS) -fPIC -pthread -I$(project_root)/src -Dsignal=thp_interpose_segv_fallback -Dmadvise=thp_interpose_madvise -c $< -o $@

$(out)/thp_container_kernelfaults.c: $(project_root)/src/thp_container.c gen_container.py
	mkdir -p $(out)
	python3 gen_container.py $< $@

$(out)/libthp_interpose.so: $(SRC) $(HANDLER_OBJ) $(project_root)/src/thp_container.h $(project_root)/src/thp_handler.h
	mkdir -p $(out)
	$(CC) $(CFLAGS) -fPIC -shared -pthread -Wl,-Bsymbolic-functions -I$(project_root)/src $(SRC) $(HANDLER_OBJ) -o $@ -ldl

$(out)/interpose_test: interpose_test.c
	mkdir -p $(out)
	$(CC) -O1 -g -std=gnu11 -Wall -pthread $< -o $@

test: $(out)/libthp_interpose.so $(out)/interpose_test
