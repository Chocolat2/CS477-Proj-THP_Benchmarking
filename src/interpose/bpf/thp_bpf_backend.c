// file: thp_bpf_backend.c
// bpf_fault backend for the LD_PRELOAD interposer: implements the project's thp_container /
// thp_handler API (thp_container.h, thp_handler.h) with the `selective` policy, but resolves first
// touches in the kernel with a bpf_fault struct_ops program (thp_bpf.bpf.c) instead of a
// userfaultfd handler thread. Linked into libthp_interpose_bpf.so in place of the project's
// thp_container.c + thp_handler.c (which are not modified).
//
// Per process:
//   - one BPF object (skeleton) and one bpf_fault fault_link, loaded at the first container. The fault_link
//     is attached with the first container's range; later containers are added with
//     bpf_link__fault_register() and removed with bpf_link__fault_unregister().
//   - one promoter thread that drains the ring buffer: for each dense region it unregisters the
//     region from bpf_fault (as the selective handler does with UFFDIO_UNREGISTER), then
//     MADV_HUGEPAGE + MADV_COLLAPSE with THP_COLLAPSE_RETRIES retries on EAGAIN.
// Per container: an aligned private anonymous mapping (MADV_NOHUGEPAGE, as selective), registered
// with the fault_link; a "handler" record that the promoter finds by address. thp_handler_stop() waits
// for in-flight promotions of its container, unregisters the range and deletes its region entries.
//
// Requires the bpf_fault kernel (Linux 6.17 + bpf_fault) and CAP_BPF (+ CAP_PERFMON) in the
// process (e.g. ambient capabilities via setpriv). Without them container creation fails and the
// interposer passes the allocation through (create_failures in its stats).
# define _GNU_SOURCE
# include <errno.h>
# include <pthread.h>
# include <stdint.h>
# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <sys/mman.h>
# include <time.h>
# include <unistd.h>
# include <bpf/bpf.h>
# include <bpf/libbpf.h>
# include "thp_container.h"
# include "thp_handler.h"
# include "thp_bpf.skel.h"
int thp_interpose_madvise(void * address, size_t length, int advice);   // thp_interpose.c: MADV_COLLAPSE EAGAIN backoff

# ifndef MADV_COLLAPSE
#  define MADV_COLLAPSE 25
# endif

// Configuration globals of thp_container.c / thp_handler.c (the interposer sets them from env).
size_t THP_BASE_PAGE_BYTES = 4096UL;
size_t THP_REGION_BYTES = 2097152UL;
size_t THP_DENSITY_THRESHOLD_PAGES = 384;
size_t THP_RUN_THRESHOLD_PAGES = 256;
size_t THP_COLLAPSE_RETRIES = 3;
size_t THP_RECLAIM_INTERVAL_MS = 100;
size_t THP_RECLAIM_COLD_EPOCHS = 10;
size_t THP_RECLAIM_ZERO_THRESHOLD_PAGES = 256;
// The interposer's reservation adoption (tcmalloc): map the container exactly here.
__thread void * thp_interpose_place_at __attribute__((tls_model("initial-exec")));

struct thp_handler
{
    struct thp_container * container;
    struct thp_handler_stats stats;
    int busy;      // promotions in flight on this container
    int stopped;
    struct thp_handler * next;
};

static pthread_mutex_t bpf_lock = PTHREAD_MUTEX_INITIALIZER;   // load, registry, fault_link
static pthread_cond_t bpf_idle = PTHREAD_COND_INITIALIZER;
static struct thp_bpf * skel;
static struct bpf_link * fault_link;
static struct ring_buffer * ring;
static int load_errno;          // sticky: a failed load is not retried
static struct thp_handler * live;
static pthread_t promoter;
static int promoter_started;

static int quiet_print(enum libbpf_print_level level, const char * format, va_list args)
{
    return level == LIBBPF_WARN ? vfprintf(stderr, format, args) : 0;
}

static uint64_t now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

// Promote one dense region (called on the promoter thread).
static int on_dense(void * context, void * data, size_t size)
{
    (void)context;
    if (size < sizeof(uint64_t))
        return 0;
    uintptr_t address = (uintptr_t)*(const uint64_t *)data;
    struct thp_handler * handler;

    pthread_mutex_lock(&bpf_lock);
    for (handler = live; handler; handler = handler->next)
        if (!handler->stopped && address >= (uintptr_t)handler->container->base &&
            address - (uintptr_t)handler->container->base < handler->container->length)
            break;
    if (handler)
        ++handler->busy;
    pthread_mutex_unlock(&bpf_lock);
    if (!handler)
        return 0;   // container already gone: stale event

    struct thp_handler_stats * s = &handler->stats;
    int failure = 0;
    // Stop intercepting the region first (selective: UFFDIO_UNREGISTER before MADV_HUGEPAGE).
    if (bpf_link__fault_unregister(bpf_link__fd(fault_link), address, THP_REGION_BYTES) != 0)
        failure = errno;
    if (failure == 0 && madvise((void *)address, THP_REGION_BYTES, MADV_HUGEPAGE) != 0)
        failure = errno;
    for (size_t retries = 0; failure == 0;)
    {
        uint64_t started = now_ns();
        int result = thp_interpose_madvise((void *)address, THP_REGION_BYTES, MADV_COLLAPSE);  // EAGAIN backoff
        int error = result == 0 ? 0 : errno;
        s->collapse_ns += now_ns() - started;
        ++s->collapse_attempts;
        if (error == 0)
            break;
        ++s->collapse_failures;
        if (error != EAGAIN || retries++ == THP_COLLAPSE_RETRIES)
        {
            failure = error;
            break;
        }
    }
    pthread_mutex_lock(&bpf_lock);
    if (failure == 0)
        ++s->promoted_regions;
    else
        ++s->failed_regions;
    --handler->busy;
    pthread_cond_broadcast(&bpf_idle);
    pthread_mutex_unlock(&bpf_lock);
    return 0;
}

static void * promoter_main(void * argument) __attribute__((noreturn));
static void * promoter_main(void * argument)
{
    (void)argument;
    for (;;)
        if (ring_buffer__poll(ring, 100) < 0 && errno != EINTR)
            usleep(1000);
}

// Load the program once per process (caller holds bpf_lock).
static int load_locked(void)
{
    if (skel)
        return 0;
    if (load_errno)
    {
        errno = load_errno;
        return -1;
    }
    libbpf_set_print(quiet_print);
    skel = thp_bpf__open();
    if (!skel)
        goto fail;
    skel->rodata->density_threshold = (__u32)THP_DENSITY_THRESHOLD_PAGES;
    skel->rodata->run_threshold = (__u32)THP_RUN_THRESHOLD_PAGES;
    if (thp_bpf__load(skel) != 0)
        goto fail;
    ring = ring_buffer__new(bpf_map__fd(skel->maps.promote), on_dense, NULL, NULL);
    if (!ring)
        goto fail;
    return 0;
fail:
    load_errno = errno ? errno : EINVAL;
    if (skel)
        thp_bpf__destroy(skel);
    skel = NULL;
    errno = load_errno;
    return -1;
}

// Load the program from the interposer's constructor, before main(): libbpf allocates (libelf calloc),
// and a lazy load from the first container creation can run inside the program's allocator while it
// holds its own lock -- tcmalloc calls mprotect() (-> reservation adoption -> container) with its
// page-heap lock held, and the calloc then deadlocks on that lock (E8 fleetbench hang).
void thp_bpf_preload(void)
{
    pthread_mutex_lock(&bpf_lock);
    (void)load_locked();
    pthread_mutex_unlock(&bpf_lock);
}

static int register_locked(void * base, size_t length)
{
    if (!fault_link)
    {
        fault_link = bpf_map__attach_fault_ops(skel->maps.thp_bpf_ops, base, length, 0);
        if (!fault_link || libbpf_get_error(fault_link))
        {
            int error = fault_link ? -(int)libbpf_get_error(fault_link) : errno;
            fault_link = NULL;
            errno = error ? error : EINVAL;
            return -1;
        }
        // One promoter per process. The interposer turns this pthread_create into a pool thread.
        if (!promoter_started && pthread_create(&promoter, NULL, promoter_main, NULL) == 0)
            promoter_started = 1;
        return 0;
    }
    return bpf_link__fault_register(bpf_link__fd(fault_link), (uintptr_t)base, length) == 0 ? 0 : -1;
}

// [CONTAINER API] =======================
int thp_container_create(struct thp_container ** output, size_t region_count, enum thp_policy_mode policy)
{
    if (!output || *output || region_count == 0 || !THP_POLICY_TRACKED(policy))
    {
        errno = EINVAL;
        return -1;
    }
    struct thp_container * c = calloc(1, sizeof(*c));
    if (!c)
        return -1;
    c->region_count = region_count;
    c->base_page_bytes = THP_BASE_PAGE_BYTES;
    c->region_bytes = THP_REGION_BYTES;
    c->length = region_count * THP_REGION_BYTES;
    c->policy = THP_POLICY_SELECTIVE;
    c->uffd = -1;
    pthread_mutex_init(&c->mutex, NULL);

    void * base;
    if (thp_interpose_place_at)
    {
        base = mmap(thp_interpose_place_at, c->length, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (base == MAP_FAILED)
            goto fail_free;
    }
    else
    {
        size_t total = c->length + THP_REGION_BYTES;
        char * raw = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (raw == MAP_FAILED)
            goto fail_free;
        uintptr_t aligned = ((uintptr_t)raw + THP_REGION_BYTES - 1) & ~(uintptr_t)(THP_REGION_BYTES - 1);
        if (aligned > (uintptr_t)raw)
            munmap(raw, aligned - (uintptr_t)raw);
        size_t suffix = (uintptr_t)raw + total - (aligned + c->length);
        if (suffix)
            munmap((void *)(aligned + c->length), suffix);
        base = (void *)aligned;
    }
    c->base = base;
    if (madvise(base, c->length, MADV_NOHUGEPAGE) != 0)
        goto fail_unmap;
    pthread_mutex_lock(&bpf_lock);
    int result = load_locked() == 0 ? register_locked(base, c->length) : -1;
    int error = errno;
    pthread_mutex_unlock(&bpf_lock);
    if (result != 0)
    {
        errno = error;
        goto fail_unmap;
    }
    *output = c;
    return 0;

fail_unmap:
    error = errno;
    if (!thp_interpose_place_at)   // an adopted reservation is restored by the interposer
        munmap(c->base, c->length);
    errno = error;
fail_free:
    error = errno;
    pthread_mutex_destroy(&c->mutex);
    free(c);
    errno = error;
    return -1;
}

int thp_container_destroy(struct thp_container * container)
{
    if (!container)
        return 0;
    if (container->handler_attached)
    {
        errno = EBUSY;
        return -1;
    }
    munmap(container->base, container->length);
    pthread_mutex_destroy(&container->mutex);
    free(container);
    return 0;
}

// Not used by the interposer; present so the symbol set matches thp_container.c.
int thp_container_enable_khugepaged(struct thp_container * container) { (void)container; errno = EINVAL; return -1; }
int thp_container_region(struct thp_container * container, size_t index, struct thp_region * snapshot)
{ (void)container; (void)index; (void)snapshot; errno = ENOTSUP; return -1; }
void thp_container_region_destroy(struct thp_region * region) { (void)region; }

// [HANDLER API] =========================
int thp_handler_start(struct thp_handler ** output, struct thp_container * container)
{
    if (!output || *output || !container)
    {
        errno = EINVAL;
        return -1;
    }
    struct thp_handler * h = calloc(1, sizeof(*h));
    if (!h)
        return -1;
    h->container = container;
    container->handler_attached = 1;
    pthread_mutex_lock(&bpf_lock);
    h->next = live;
    live = h;
    pthread_mutex_unlock(&bpf_lock);
    *output = h;
    return 0;
}

int thp_handler_snapshot(struct thp_handler * handler, struct thp_handler_stats * stats)
{
    if (!handler || !stats)
    {
        errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&bpf_lock);
    *stats = handler->stats;
    pthread_mutex_unlock(&bpf_lock);
    return 0;
}

int thp_handler_stop(struct thp_handler * handler)
{
    if (!handler)
    {
        errno = EINVAL;
        return -1;
    }
    struct thp_container * c = handler->container;
    pthread_mutex_lock(&bpf_lock);
    if (handler->stopped)
    {
        pthread_mutex_unlock(&bpf_lock);
        return 0;
    }
    handler->stopped = 1;
    while (handler->busy)
        pthread_cond_wait(&bpf_idle, &bpf_lock);
    // Whatever is still registered goes back to ordinary faults (ejection keeps the memory).
    if (fault_link)
        bpf_link__fault_unregister(bpf_link__fd(fault_link), (uintptr_t)c->base, c->length);
    // Collect and drop this container's region entries.
    if (skel)
    {
        int fd = bpf_map__fd(skel->maps.regions);
        for (size_t i = 0; i < c->region_count; ++i)
        {
            __u64 key = (uintptr_t)c->base + i * c->region_bytes;
            struct { __u64 bitmap[8]; __u32 touched, max_run, queued, pad; } value;
            if (bpf_map_lookup_elem(fd, &key, &value) == 0)
            {
                handler->stats.distinct_pages += value.touched;
                handler->stats.fault_events += value.touched;
                bpf_map_delete_elem(fd, &key);
            }
        }
    }
    pthread_mutex_unlock(&bpf_lock);
    return 0;
}

int thp_handler_destroy(struct thp_handler ** handler)
{
    if (!handler || !*handler)
        return 0;
    struct thp_handler * h = *handler;
    thp_handler_stop(h);
    pthread_mutex_lock(&bpf_lock);
    for (struct thp_handler ** p = &live; *p; p = &(*p)->next)
        if (*p == h)
        {
            *p = h->next;
            break;
        }
    pthread_mutex_unlock(&bpf_lock);
    h->container->handler_attached = 0;
    free(h);
    *handler = NULL;
    return 0;
}

// Process-wide BPF counters for the interposer's stats file (all zero if never loaded).
void thp_bpf_counters(unsigned long long out[6])
{
    memset(out, 0, 6 * sizeof(out[0]));
    if (!skel || !skel->bss)
        return;
    out[0] = skel->bss->fault_events;
    out[1] = skel->bss->distinct_pages;
    out[2] = skel->bss->duplicate_faults;
    out[3] = skel->bss->published;
    out[4] = skel->bss->ring_full;
    out[5] = skel->bss->map_full;
}

int thp_bpf_load_errno(void) { return load_errno; }
