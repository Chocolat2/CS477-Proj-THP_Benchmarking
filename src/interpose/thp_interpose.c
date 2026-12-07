// file: thp_interpose.c
// LD_PRELOAD interposer: route the large anonymous allocations of an unmodified program
// through the project's userfaultfd handler (thp_container + thp_handler).
//
// Every malloc/calloc/realloc/posix_memalign/aligned_alloc/memalign/valloc/pvalloc request and
// every private anonymous read-write mmap of at least THP_INTERPOSE_MIN_BYTES gets its own
// container (2 MiB-aligned, length rounded up to whole 2 MiB regions) and its own handler, so the
// handler sees every first touch and promotes dense regions exactly as in the project's own
// workloads. The matching free/munmap stops and destroys both.
//
// Operations a container cannot represent - a partial munmap, mremap, or a MAP_FIXED mapping over
// it - "eject" the container first: its handler is stopped and destroyed, the userfaultfd closed,
// and the memory stays mapped as ordinary anonymous memory (container metadata is leaked, a few
// hundred bytes per 2 MiB). The call then proceeds normally.
//
// selective_reclaim samples one container per process (thp_handler.c keeps one sampled container
// and one SIGSEGV handler), so the first container of at least THP_INTERPOSE_RECLAIM_MIN_BYTES gets
// the reclaim policy and the others plain selective. While that SIGSEGV handler is installed, a
// program's own sigaction/signal(SIGSEGV) is recorded but not installed (the sampling handler must
// keep receiving its faults).
//
// Reservations (tcmalloc and similar allocators): a private anonymous PROT_NONE mmap of at least
// THP_INTERPOSE_RESERVE_MIN_BYTES (2 MiB-aligned) is remembered. At the first mprotect() that makes
// part of it writable, the whole reservation becomes one container mapped in place (the generated
// container copy's thp_interpose_place_at), then the mprotect proceeds. The rest of the reservation
// is read-write from then on (the allocator only touches ranges it unlocked). If the container
// cannot be created, the PROT_NONE reservation is restored and left alone.
//
// After fork() the child never touches containers or handlers (their threads do not exist there):
// it passes everything through and frees container memory with a plain munmap.
//
// Environment (defaults from config.default.json "policy"):
//   THP_INTERPOSE_POLICY            selective | selective_reclaim          (selective)
//   THP_INTERPOSE_MIN_BYTES         smallest request routed to a container (4194304)
//   THP_INTERPOSE_MAX_CONTAINERS    live-container cap; beyond it requests pass through (1024)
//   THP_INTERPOSE_RECLAIM_MIN_BYTES smallest container given selective_reclaim (67108864)
//   THP_DENSITY_THRESHOLD_PAGES / THP_RUN_THRESHOLD_PAGES / THP_COLLAPSE_RETRIES (384 / 256 / 1)
//   THP_RECLAIM_INTERVAL_MS / THP_RECLAIM_COLD_EPOCHS / THP_RECLAIM_ZERO_THRESHOLD_PAGES (100 / 10 / 256, the handler defaults)
//   THP_INTERPOSE_RESERVE_MIN_BYTES smallest PROT_NONE reservation adopted on mprotect (67108864; 0 = never)
//   THP_INTERPOSE_STATS             write a JSON summary to <path>.<pid> at exit
//   THP_INTERPOSE_DISABLE=1         load but pass everything through
# define _GNU_SOURCE
# include <dlfcn.h>
# include <errno.h>
# include <pthread.h>
# include <signal.h>
# include <stdarg.h>
# include <stdint.h>
# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <sys/mman.h>
# include <unistd.h>
# include "thp_container.h"
# include "thp_handler.h"

# define EXPORT __attribute__((visibility("default")))

extern size_t THP_RECLAIM_INTERVAL_MS;
extern size_t THP_RECLAIM_COLD_EPOCHS;
extern size_t THP_RECLAIM_ZERO_THRESHOLD_PAGES;

// [REAL FUNCTIONS] ======================
static void * (*real_malloc)(size_t);
static void * (*real_calloc)(size_t, size_t);
static void * (*real_realloc)(void *, size_t);
static void (*real_free)(void *);
static int (*real_posix_memalign)(void **, size_t, size_t);
static void * (*real_aligned_alloc)(size_t, size_t);
static void * (*real_memalign)(size_t, size_t);
static size_t (*real_malloc_usable_size)(void *);
static void * (*real_mmap)(void *, size_t, int, int, int, off_t);
static int (*real_munmap)(void *, size_t);
static void * (*real_mremap)(void *, size_t, size_t, int, ...);
static int (*real_sigaction)(int, const struct sigaction *, struct sigaction *);

// dlsym() may allocate before real_calloc is known: serve those few bytes from a static arena.
static char bootstrap_arena[16384];
static size_t bootstrap_used;
static int is_bootstrap(const void * p)
{
    return (const char *)p >= bootstrap_arena && (const char *)p < bootstrap_arena + sizeof(bootstrap_arena);
}
static void * bootstrap_alloc(size_t size)
{
    size = (size + 15) & ~(size_t)15;
    if (bootstrap_used + size > sizeof(bootstrap_arena))
        return NULL;
    void * p = bootstrap_arena + bootstrap_used;
    bootstrap_used += size;
    return p; // static storage is zero-initialised, so this also serves calloc
}

// [PRIVATE ARENA] =======================
// Everything allocated while guard > 0 (container / handler metadata, pthread_create's TLS for the
// handler threads, and all allocations of those threads) comes from here, never from the program's
// allocator: an allocator such as jemalloc calls mmap while holding its own locks, so calling back
// into it from our mmap hook - or from a handler thread that an app thread, faulting on a fresh
// container page under such a lock, waits for - deadlocks. Power-of-two classes with free lists.
# define ARENA_BYTES (16UL << 30)      // virtual reservation (MAP_NORESERVE); pages appear on first use
# define ARENA_CLASSES 40
static char * arena_base, * arena_top, * arena_end;
static void * arena_free_list[ARENA_CLASSES];
static pthread_mutex_t arena_lock = PTHREAD_MUTEX_INITIALIZER;
# define ARENA_REDIRECT ((size_t)-1)    // header of an over-aligned block: size holds the real payload
static int is_arena(const void * p) { return (const char *)p >= arena_base && (const char *)p < arena_end; }
struct arena_header { size_t cls, size; };   // 16 bytes: keeps payloads 16-byte aligned

static void * arena_alloc(size_t size, int zero)
{
    size_t cls = 4;
    while (((size_t)1 << cls) < size + sizeof(struct arena_header))
        if (++cls >= ARENA_CLASSES) { errno = ENOMEM; return NULL; }
    pthread_mutex_lock(&arena_lock);
    if (arena_base == NULL)
    {
        void * base = real_mmap ? real_mmap(NULL, ARENA_BYTES, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0) : MAP_FAILED;
        if (base != MAP_FAILED)
            arena_base = arena_top = base, arena_end = arena_base + ARENA_BYTES;
    }
    struct arena_header * h = arena_free_list[cls];
    if (h)
        arena_free_list[cls] = *(void **)(h + 1);
    else if (arena_base && arena_top + ((size_t)1 << cls) <= arena_end)
        h = (struct arena_header *)arena_top, arena_top += (size_t)1 << cls, zero = 0; // fresh pages are zero
    pthread_mutex_unlock(&arena_lock);
    if (h == NULL) { errno = ENOMEM; return NULL; }
    h->cls = cls;
    h->size = size;
    if (zero)
        memset(h + 1, 0, size);
    return h + 1;
}

static void arena_release(void * p)
{
    struct arena_header * h = (struct arena_header *)p - 1;
    if (h->cls == ARENA_REDIRECT)
        h = (struct arena_header *)h->size - 1;
    pthread_mutex_lock(&arena_lock);
    *(void **)(h + 1) = arena_free_list[h->cls];
    arena_free_list[h->cls] = h;
    pthread_mutex_unlock(&arena_lock);
}

static size_t arena_usable(const void * p)
{
    const struct arena_header * h = (const struct arena_header *)p - 1;
    if (h->cls == ARENA_REDIRECT)
    {
        const char * payload = (const char *)h->size;
        return arena_usable(payload) - (size_t)((const char *)p - payload);
    }
    return ((size_t)1 << h->cls) - sizeof(*h);
}

static void * arena_aligned(size_t alignment, size_t size)
{
    if (alignment <= 16)
        return arena_alloc(size, 0);
    char * payload = arena_alloc(size + alignment + sizeof(struct arena_header), 0);
    if (payload == NULL)
        return NULL;
    uintptr_t aligned = ((uintptr_t)payload + sizeof(struct arena_header) + alignment - 1) & ~(uintptr_t)(alignment - 1);
    struct arena_header * h = (struct arena_header *)aligned - 1;
    h->cls = ARENA_REDIRECT;
    h->size = (size_t)payload;
    return (void *)aligned;
}

// [STATE] ===============================
struct entry
{
    struct thp_container * container;
    struct thp_handler * handler;
    size_t requested;   // bytes the program asked for
    int from_mmap;      // 1: created by mmap (released by munmap); 0: by malloc family (released by free)
    int reclaim;        // 1: this handler owns the process's selective_reclaim sampling
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct entry * table;          // live containers, unordered
static size_t table_count, table_capacity;
static __thread int guard __attribute__((tls_model("initial-exec"))); // initial-exec: no __tls_get_addr (it can malloc after dlopen -> recursion)
//            // >0 while this thread is inside the interposer
static int ready, disabled, forked_child, reclaim_owned, policy_reclaim;
static int foreign_malloc;
static void pool_start(void);
static size_t min_bytes = 4u << 20, max_containers = 1024, reclaim_min_bytes = 64u << 20, reserve_min_bytes = 64u << 20;
static const char * stats_path;
static struct sigaction app_segv;     // program's SIGSEGV handler request, deferred while sampling
static int app_segv_pending;
static struct
{
    size_t created, created_bytes, destroyed, ejected, pass_cap, create_failures, reclaim_containers;
    size_t peak_live, peak_live_bytes, live_bytes, swallowed_sigsegv, realloc_moves;
    size_t reservations_seen, reservations_adopted, adopt_failures, pool_empty;
    struct thp_handler_stats handler; // summed over stopped handlers (plus live ones at exit)
} st;

static size_t env_size(const char * name, size_t fallback)
{
    const char * value = getenv(name);
    return value && *value ? (size_t)strtoull(value, NULL, 0) : fallback;
}

static void add_stats(const struct thp_handler_stats * s)
{
    st.handler.fault_events += s->fault_events;
    st.handler.distinct_pages += s->distinct_pages;
    st.handler.stale_events += s->stale_events;
    st.handler.collapse_attempts += s->collapse_attempts;
    st.handler.collapse_failures += s->collapse_failures;
    st.handler.promoted_regions += s->promoted_regions;
    st.handler.failed_regions += s->failed_regions;
    st.handler.collapse_ns += s->collapse_ns;
    if (s->runtime_errno && !st.handler.runtime_errno)
        st.handler.runtime_errno = s->runtime_errno;
}

// [CONTAINER LIFECYCLE] (caller holds lock and guard) ====
static void * container_new(size_t size, int from_mmap)
{
    if (forked_child || disabled || !ready || size < min_bytes)
        return NULL;
    if (table_count >= max_containers)
    {
        ++st.pass_cap;
        return NULL;
    }
    if (table_count == table_capacity)
    {
        size_t capacity = table_capacity ? table_capacity * 2 : 64;
        struct entry * grown = realloc(table, capacity * sizeof(*grown));
        if (grown == NULL)
            return NULL;
        table = grown;
        table_capacity = capacity;
    }
    size_t regions = (size + THP_REGION_BYTES - 1) / THP_REGION_BYTES;
    int reclaim = policy_reclaim && !reclaim_owned && size >= reclaim_min_bytes;
    struct thp_container * container = NULL;
    struct thp_handler * handler = NULL;
    if (thp_container_create(&container, regions, reclaim ? THP_POLICY_SELECTIVE_RECLAIM : THP_POLICY_SELECTIVE) != 0)
    {
        ++st.create_failures;
        return NULL;
    }
    if (thp_handler_start(&handler, container) != 0)
    {
        ++st.create_failures;
        thp_container_destroy(container);
        return NULL;
    }
    if (reclaim)
    {
        reclaim_owned = 1;
        ++st.reclaim_containers;
    }
    table[table_count++] = (struct entry){ container, handler, size, from_mmap, reclaim };
    ++st.created;
    st.created_bytes += container->length;
    st.live_bytes += container->length;
    if (table_count > st.peak_live)
        st.peak_live = table_count;
    if (st.live_bytes > st.peak_live_bytes)
        st.peak_live_bytes = st.live_bytes;
    return container->base;
}

static void restore_app_segv(void)
{
    // The sampling handler is gone: install what the program asked for meanwhile.
    if (app_segv_pending && !reclaim_owned)
    {
        real_sigaction(SIGSEGV, &app_segv, NULL);
        app_segv_pending = 0;
    }
}

// Stop the handler, collect its counters and free it; returns the container (still mapped).
static struct thp_container * entry_release(size_t index)
{
    struct entry e = table[index];
    struct thp_handler_stats s;
    table[index] = table[--table_count];
    st.live_bytes -= e.container->length;
    thp_handler_stop(e.handler);
    if (thp_handler_snapshot(e.handler, &s) == 0)
        add_stats(&s);
    thp_handler_destroy(&e.handler);
    if (e.reclaim)
    {
        reclaim_owned = 0;
        restore_app_segv();
    }
    return e.container;
}

static void entry_destroy(size_t index)
{
    thp_container_destroy(entry_release(index));
    ++st.destroyed;
}

// Keep the memory as ordinary anonymous memory; the container struct is deliberately leaked
// (thp_container_destroy would unmap it).
static void entry_eject(size_t index)
{
    entry_release(index);
    ++st.ejected;
}

static ssize_t find_base(const void * p)
{
    for (size_t i = 0; i < table_count; ++i)
        if (table[i].container->base == p)
            return (ssize_t)i;
    return -1;
}

static ssize_t find_overlap(uintptr_t start, uintptr_t end)
{
    for (size_t i = 0; i < table_count; ++i)
    {
        uintptr_t base = (uintptr_t)table[i].container->base;
        if (start < base + table[i].container->length && base < end)
            return (ssize_t)i;
    }
    return -1;
}

// Fast reject for free()/realloc(): container bases are always region-aligned.
static int maybe_container(const void * p)
{
    return p != NULL && ((uintptr_t)p & (THP_REGION_BYTES - 1)) == 0 &&
           __atomic_load_n(&table_count, __ATOMIC_RELAXED) != 0;
}

// [FORK] ================================
static void before_fork(void) { pthread_mutex_lock(&lock); pthread_mutex_lock(&arena_lock); }
static void after_fork_parent(void) { pthread_mutex_unlock(&arena_lock); pthread_mutex_unlock(&lock); }
static void after_fork_child(void)
{
    forked_child = 1; // handler threads do not exist here: never stop/join them
    pthread_mutex_unlock(&arena_lock);
    pthread_mutex_unlock(&lock);
}

// [SETUP / TEARDOWN] ====================
// Resolve the next definitions lazily: other libraries' constructors may allocate before ours
// runs. While dlsym() itself allocates, those requests are served from the bootstrap arena.
static int resolving;
static void resolve(void)
{
    if (real_free || resolving)
        return;
    resolving = 1;
    real_malloc = dlsym(RTLD_NEXT, "malloc");
    real_calloc = dlsym(RTLD_NEXT, "calloc");
    real_realloc = dlsym(RTLD_NEXT, "realloc");
    real_free = dlsym(RTLD_NEXT, "free");
    real_posix_memalign = dlsym(RTLD_NEXT, "posix_memalign");
    real_aligned_alloc = dlsym(RTLD_NEXT, "aligned_alloc");
    real_memalign = dlsym(RTLD_NEXT, "memalign");
    real_malloc_usable_size = dlsym(RTLD_NEXT, "malloc_usable_size");
    real_mmap = dlsym(RTLD_NEXT, "mmap");
    real_munmap = dlsym(RTLD_NEXT, "munmap");
    real_mremap = dlsym(RTLD_NEXT, "mremap");
    real_sigaction = dlsym(RTLD_NEXT, "sigaction");
    resolving = 0;
}
# define RESOLVE() do { if (!real_free) resolve(); } while (0)

__attribute__((constructor)) static void interpose_init(void)
{
    guard++;
    resolve();
    const char * policy = getenv("THP_INTERPOSE_POLICY");
    policy_reclaim = policy && strcmp(policy, "selective_reclaim") == 0;
    disabled = env_size("THP_INTERPOSE_DISABLE", 0) != 0;
    min_bytes = env_size("THP_INTERPOSE_MIN_BYTES", min_bytes);
    if (min_bytes < THP_REGION_BYTES)
        min_bytes = THP_REGION_BYTES;
    max_containers = env_size("THP_INTERPOSE_MAX_CONTAINERS", max_containers);
    reclaim_min_bytes = env_size("THP_INTERPOSE_RECLAIM_MIN_BYTES", reclaim_min_bytes);
    reserve_min_bytes = env_size("THP_INTERPOSE_RESERVE_MIN_BYTES", reserve_min_bytes);
    THP_DENSITY_THRESHOLD_PAGES = env_size("THP_DENSITY_THRESHOLD_PAGES", 384);
    THP_RUN_THRESHOLD_PAGES = env_size("THP_RUN_THRESHOLD_PAGES", 256);
    THP_COLLAPSE_RETRIES = env_size("THP_COLLAPSE_RETRIES", 1);
    THP_RECLAIM_INTERVAL_MS = env_size("THP_RECLAIM_INTERVAL_MS", 100);
    THP_RECLAIM_COLD_EPOCHS = env_size("THP_RECLAIM_COLD_EPOCHS", 10);
    THP_RECLAIM_ZERO_THRESHOLD_PAGES = env_size("THP_RECLAIM_ZERO_THRESHOLD_PAGES", 256);
    // copy: programs such as redis-server rewrite the original environment block (setproctitle)
    static char stats_copy[4000];
    const char * stats_env = getenv("THP_INTERPOSE_STATS");
    if (stats_env && strlen(stats_env) < sizeof(stats_copy))
        stats_path = strcpy(stats_copy, stats_env);
    pthread_atfork(before_fork, after_fork_parent, after_fork_child);
    ready = real_malloc && real_free && real_mmap && real_munmap;
    if (ready && !disabled)
    {
        guard--;              // pool threads are created as ordinary threads
        pool_start();
        guard++;
    }
    guard--;
}

__attribute__((destructor)) static void interpose_fini(void)
{
    if (!stats_path || !ready)
        return;
    guard++;
    pthread_mutex_lock(&lock);
    struct thp_handler_stats total = st.handler, s;
    if (!forked_child)
        for (size_t i = 0; i < table_count; ++i)   // live handlers: counters so far
            if (thp_handler_snapshot(table[i].handler, &s) == 0)
            {
                total.fault_events += s.fault_events;
                total.distinct_pages += s.distinct_pages;
                total.stale_events += s.stale_events;
                total.collapse_attempts += s.collapse_attempts;
                total.collapse_failures += s.collapse_failures;
                total.promoted_regions += s.promoted_regions;
                total.failed_regions += s.failed_regions;
                total.collapse_ns += s.collapse_ns;
                if (s.runtime_errno && !total.runtime_errno)
                    total.runtime_errno = s.runtime_errno;
            }
    char path[4096];
    snprintf(path, sizeof(path), "%s.%d", stats_path, (int)getpid());
    FILE * out = fopen(path, "w");
    if (out)
    {
        fprintf(out, "{\"policy\": \"%s\", \"forked_child\": %d, \"min_bytes\": %zu, \"created\": %zu, "
                "\"created_bytes\": %zu, \"destroyed\": %zu, \"ejected\": %zu, \"live_at_exit\": %zu, "
                "\"peak_live\": %zu, \"peak_live_bytes\": %zu, \"pass_cap\": %zu, \"create_failures\": %zu, "
                "\"reclaim_containers\": %zu, \"swallowed_sigsegv\": %zu, \"realloc_moves\": %zu, "
                "\"reservations_seen\": %zu, \"reservations_adopted\": %zu, \"adopt_failures\": %zu, "
                "\"pool_empty\": %zu, \"foreign_malloc\": %d, "
                "\"fault_events\": %zu, \"distinct_pages\": %zu, \"stale_events\": %zu, \"collapse_attempts\": %zu, "
                "\"collapse_failures\": %zu, \"promoted_regions\": %zu, \"failed_regions\": %zu, "
                "\"collapse_ns\": %llu, \"runtime_errno\": %d}\n",
                policy_reclaim ? "selective_reclaim" : "selective", forked_child, min_bytes, st.created,
                st.created_bytes, st.destroyed, st.ejected, table_count, st.peak_live, st.peak_live_bytes,
                st.pass_cap, st.create_failures, st.reclaim_containers, st.swallowed_sigsegv, st.realloc_moves,
                st.reservations_seen, st.reservations_adopted, st.adopt_failures, st.pool_empty, foreign_malloc,
                total.fault_events, total.distinct_pages, total.stale_events, total.collapse_attempts,
                total.collapse_failures, total.promoted_regions, total.failed_regions,
                (unsigned long long)total.collapse_ns, total.runtime_errno);
        fclose(out);
    }
    pthread_mutex_unlock(&lock);
    guard--;
}

// [MALLOC FAMILY] =======================
static void * routed(size_t size)
{
    if (guard || size < min_bytes || forked_child || disabled || !ready)
        return NULL;
    guard++;
    pthread_mutex_lock(&lock);
    void * p = container_new(size, 0);
    pthread_mutex_unlock(&lock);
    guard--;
    return p;
}

// Returns 1 and releases p if it is a malloc-family container.
static int routed_free(void * p)
{
    if (guard || !maybe_container(p))
        return 0;
    guard++;
    pthread_mutex_lock(&lock);
    ssize_t i = find_base(p);
    int ours = i >= 0 && !table[i].from_mmap;
    if (ours)
    {
        if (forked_child)
        {
            real_munmap(table[i].container->base, table[i].container->length);
            table[i] = table[--table_count];
        }
        else
            entry_destroy((size_t)i);
    }
    pthread_mutex_unlock(&lock);
    guard--;
    return ours;
}

static size_t routed_size(void * p) // usable bytes of a malloc-family container, 0 if not ours
{
    size_t size = 0;
    if (!maybe_container(p))
        return 0;
    guard++;
    pthread_mutex_lock(&lock);
    ssize_t i = find_base(p);
    if (i >= 0 && !table[i].from_mmap)
        size = table[i].container->length;
    pthread_mutex_unlock(&lock);
    guard--;
    return size;
}

EXPORT void * malloc(size_t size)
{
    RESOLVE();
    if (!real_malloc)
        return bootstrap_alloc(size);
    if (guard)
        return arena_alloc(size, 0);
    void * p = routed(size);
    return p ? p : real_malloc(size);
}

EXPORT void * calloc(size_t count, size_t size)
{
    RESOLVE();
    if (!real_calloc)
        return bootstrap_alloc(count * size);
    size_t total;
    if (__builtin_mul_overflow(count, size, &total))
    {
        errno = ENOMEM;
        return NULL;
    }
    if (guard)
        return arena_alloc(total, 1);
    void * p = routed(total); // container memory is zero-filled by the handler
    return p ? p : real_calloc(count, size);
}

EXPORT void free(void * p)
{
    if (p == NULL || is_bootstrap(p))
        return;
    if (is_arena(p))
    {
        arena_release(p);
        return;
    }
    RESOLVE();
    if (!routed_free(p))
        real_free(p);
}

EXPORT void * realloc(void * p, size_t size)
{
    if (p == NULL)
        return malloc(size);
    RESOLVE();
    if (is_bootstrap(p))
    {
        void * q = malloc(size);
        if (q)
            memcpy(q, p, size < sizeof(bootstrap_arena) ? size : sizeof(bootstrap_arena));
        return q;
    }
    if (is_arena(p) || guard)
    {
        if (!is_arena(p))           // a program block reallocated from inside the interposer: unexpected
            return real_realloc(p, size);
        size_t old = arena_usable(p);
        if (size <= old)
            return p;
        void * q = arena_alloc(size, 0);
        if (q)
        {
            memcpy(q, p, old);
            arena_release(p);
        }
        return q;
    }
    size_t have = routed_size(p);
    if (have)
    {
        if (size <= have && size >= min_bytes)
            return p;                         // still fits in the container's regions
        void * q = malloc(size);
        if (q == NULL)
            return NULL;
        memcpy(q, p, have < size ? have : size);
        free(p);
        __atomic_add_fetch(&st.realloc_moves, 1, __ATOMIC_RELAXED);
        return q;
    }
    if (!guard && size >= min_bytes && ready && !forked_child && !disabled)
    {
        void * q = routed(size);              // growing into container territory
        if (q)
        {
            size_t old = real_malloc_usable_size ? real_malloc_usable_size(p) : 0;
            memcpy(q, p, old < size ? old : size);
            real_free(p);
            __atomic_add_fetch(&st.realloc_moves, 1, __ATOMIC_RELAXED);
            return q;
        }
    }
    return real_realloc(p, size);
}

EXPORT int posix_memalign(void ** out, size_t alignment, size_t size)
{
    RESOLVE();
    if (guard)
    {
        void * p = arena_aligned(alignment, size);
        if (p == NULL)
            return ENOMEM;
        *out = p;
        return 0;
    }
    if (alignment <= THP_REGION_BYTES)
    {
        void * p = routed(size);
        if (p)
        {
            *out = p;
            return 0;
        }
    }
    return real_posix_memalign(out, alignment, size);
}

EXPORT void * aligned_alloc(size_t alignment, size_t size)
{
    RESOLVE();
    if (guard)
        return arena_aligned(alignment, size);
    void * p = alignment <= THP_REGION_BYTES ? routed(size) : NULL;
    return p ? p : real_aligned_alloc(alignment, size);
}

EXPORT void * memalign(size_t alignment, size_t size)
{
    RESOLVE();
    if (guard)
        return arena_aligned(alignment, size);
    void * p = alignment <= THP_REGION_BYTES ? routed(size) : NULL;
    return p ? p : real_memalign(alignment, size);
}

EXPORT void * valloc(size_t size) { return memalign((size_t)sysconf(_SC_PAGESIZE), size); }

EXPORT void * pvalloc(size_t size)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    return memalign(page, (size + page - 1) & ~(page - 1));
}

EXPORT size_t malloc_usable_size(void * p)
{
    if (p == NULL || is_bootstrap(p))
        return 0;
    if (is_arena(p))
        return arena_usable(p);
    RESOLVE();
    size_t size = guard ? 0 : routed_size(p);
    return size ? size : real_malloc_usable_size(p);
}

// [THREADS] =============================
// The handler starts its fault / promotion / reclaim threads with pthread_create(). From inside a
// hook that can run while the program holds its own allocator lock (jemalloc's or tcmalloc's mmap /
// mprotect), a real pthread_create would allocate the new thread's TLS through that allocator and
// deadlock (with tcmalloc linked into the executable, glibc always allocates through it). So under
// guard the hook does not create a thread: it hands the function to an idle, already running pool
// thread and returns that thread's id (pthread_join works: the pool thread exits when the function
// returns). A keeper thread tops the pool up from outside any lock. If the pool is empty, a process
// whose malloc is ours falls back to a real pthread_create (its TLS then comes from the private
// arena); a process with a foreign allocator gets EAGAIN and the container is not created.
// Pool threads run with guard = 1 for life: their allocations go to the private arena and their
// own mmap calls are never turned into containers.
# include <semaphore.h>
# define POOL_TARGET 16
struct spare { struct spare * next; pthread_t id; sem_t go; void * (*fn)(void *); void * arg; };
static struct spare * pool_idle;
static size_t pool_count;
static pthread_mutex_t pool_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pool_low = PTHREAD_COND_INITIALIZER;
static int (*real_create)(pthread_t *, const pthread_attr_t *, void * (*)(void *), void *);

static void * spare_main(void * raw)
{
    struct spare * self = raw;
    guard = 1;
    while (sem_wait(&self->go) != 0)
        ;
    void * (*fn)(void *) = self->fn, * arg = self->arg;
    sem_destroy(&self->go);
    arena_release(self);
    return fn(arg);
}

static int spare_add(void)   // called without guard, outside any interposer lock
{
    struct spare * s = arena_alloc(sizeof(*s), 1);
    if (s == NULL || sem_init(&s->go, 0, 0) != 0)
        return -1;
    if (real_create(&s->id, NULL, spare_main, s) != 0)
    {
        sem_destroy(&s->go);
        arena_release(s);
        return -1;
    }
    pthread_mutex_lock(&pool_lock);
    s->next = pool_idle;
    pool_idle = s;
    ++pool_count;
    pthread_mutex_unlock(&pool_lock);
    return 0;
}

static void * keeper_main(void * unused)
{
    (void)unused;
    for (;;)
    {
        pthread_mutex_lock(&pool_lock);
        while (pool_count >= POOL_TARGET)
            pthread_cond_wait(&pool_low, &pool_lock);
        pthread_mutex_unlock(&pool_lock);
        if (spare_add() != 0)
            usleep(10000);
    }
    return NULL;
}

static void pool_start(void)   // constructor: no program lock can be held yet
{
    real_create = dlsym(RTLD_NEXT, "pthread_create");
    void * global_malloc = dlsym(RTLD_DEFAULT, "malloc");
    foreign_malloc = global_malloc != NULL && global_malloc != (void *)malloc;
    if (real_create == NULL)
        return;
    for (int i = 0; i < POOL_TARGET; ++i)
        spare_add();
    pthread_t keeper;
    if (real_create(&keeper, NULL, keeper_main, NULL) == 0)
        pthread_detach(keeper);
}

EXPORT int pthread_create(pthread_t * thread, const pthread_attr_t * attr, void * (*fn)(void *), void * arg)
{
    if (real_create == NULL)
        real_create = dlsym(RTLD_NEXT, "pthread_create");
    if (!guard)
        return real_create(thread, attr, fn, arg);
    pthread_mutex_lock(&pool_lock);
    struct spare * s = pool_idle;
    if (s)
    {
        pool_idle = s->next;
        --pool_count;
        pthread_cond_signal(&pool_low);
    }
    pthread_mutex_unlock(&pool_lock);
    if (s == NULL)
    {
        __atomic_add_fetch(&st.pool_empty, 1, __ATOMIC_RELAXED);
        if (foreign_malloc)
            return EAGAIN;
        return real_create(thread, attr, fn, arg);   // TLS from our malloc -> private arena (guard)
    }
    s->fn = fn;
    s->arg = arg;
    *thread = s->id;
    sem_post(&s->go);
    return 0;
}

// [MMAP FAMILY] =========================
static int interceptable(void * addr, size_t length, int prot, int flags, int fd)
{
    (void)addr; // a placement hint without MAP_FIXED is only a hint: the container is placed by the kernel
    return !guard && ready && !forked_child && !disabled && fd == -1 && length >= min_bytes &&
           prot == (PROT_READ | PROT_WRITE) && (flags & MAP_ANONYMOUS) && (flags & MAP_PRIVATE) &&
           !(flags & (MAP_FIXED | MAP_FIXED_NOREPLACE | MAP_SHARED | MAP_GROWSDOWN | MAP_STACK | MAP_HUGETLB));
}

// Eject any container overlapping [start, start + length) before the caller changes it.
static void eject_overlapping(void * start, size_t length)
{
    if (guard || !__atomic_load_n(&table_count, __ATOMIC_RELAXED))
        return;
    guard++;
    pthread_mutex_lock(&lock);
    ssize_t i;
    while ((i = find_overlap((uintptr_t)start, (uintptr_t)start + length)) >= 0)
    {
        if (forked_child)
            table[i] = table[--table_count];
        else
            entry_eject((size_t)i);
    }
    pthread_mutex_unlock(&lock);
    guard--;
}

// [RESERVATIONS] ========================
# define MAX_RESERVATIONS 256
extern __thread void * thp_interpose_place_at;   // generated container copy (gen_container.py)
static struct { uintptr_t start, end; } reservations[MAX_RESERVATIONS];
static size_t reservation_count;                    // under lock

static int reservable(size_t length, int prot, int flags, int fd)
{
    return !guard && ready && !forked_child && !disabled && reserve_min_bytes && fd == -1 &&
           length >= reserve_min_bytes && length % THP_REGION_BYTES == 0 && prot == PROT_NONE &&
           (flags & MAP_ANONYMOUS) && (flags & MAP_PRIVATE) && !(flags & (MAP_SHARED | MAP_HUGETLB | MAP_FIXED));
}

static void reservation_add(void * p, size_t length)
{
    if (((uintptr_t)p & (THP_REGION_BYTES - 1)) != 0)
        return;
    guard++;
    pthread_mutex_lock(&lock);
    if (reservation_count < MAX_RESERVATIONS)
    {
        reservations[reservation_count].start = (uintptr_t)p;
        reservations[reservation_count].end = (uintptr_t)p + length;
        ++reservation_count;
        ++st.reservations_seen;
    }
    pthread_mutex_unlock(&lock);
    guard--;
}

// Forget every reservation overlapping [start, start + length) (munmap, mremap, MAP_FIXED over it).
static void reservation_drop(void * start, size_t length)
{
    if (guard || !__atomic_load_n(&reservation_count, __ATOMIC_RELAXED))
        return;
    guard++;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < reservation_count;)
        if (reservations[i].start < (uintptr_t)start + length && (uintptr_t)start < reservations[i].end)
            reservations[i] = reservations[--reservation_count];
        else
            ++i;
    pthread_mutex_unlock(&lock);
    guard--;
}

// First writable mprotect into a reservation: map the whole reservation as one container in place.
static void reservation_adopt(void * addr)
{
    guard++;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < reservation_count; ++i)
    {
        if ((uintptr_t)addr < reservations[i].start || (uintptr_t)addr >= reservations[i].end)
            continue;
        uintptr_t start = reservations[i].start, end = reservations[i].end;
        reservations[i] = reservations[--reservation_count];   // adopted or not: never again
        thp_interpose_place_at = (void *)start;
        void * p = container_new(end - start, 1);
        thp_interpose_place_at = NULL;
        if (p == (void *)start)
            ++st.reservations_adopted;
        else
        {
            // container creation may have mapped (and then unmapped) the range: put the reservation back
            if (real_mmap((void *)start, end - start, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0) == MAP_FAILED)
                errno = ENOMEM;   // only short of memory; the program's mprotect then fails too
            ++st.adopt_failures;
        }
        break;
    }
    pthread_mutex_unlock(&lock);
    guard--;
}

EXPORT int mprotect(void * addr, size_t length, int prot)
{
    static int (*real_mprotect)(void *, size_t, int);
    if (real_mprotect == NULL)
        real_mprotect = dlsym(RTLD_NEXT, "mprotect");
    if (!guard && (prot & PROT_WRITE) && !forked_child && __atomic_load_n(&reservation_count, __ATOMIC_RELAXED))
        reservation_adopt(addr);
    return real_mprotect(addr, length, prot);
}

EXPORT void * mmap(void * addr, size_t length, int prot, int flags, int fd, off_t offset)
{
    RESOLVE();
    if (reservable(length, prot, flags, fd))
    {
        void * p = real_mmap(addr, length, prot, flags, fd, offset);
        if (p != MAP_FAILED)
            reservation_add(p, length);
        return p;
    }
    if (flags & MAP_FIXED)
        reservation_drop(addr, length);
    if (interceptable(addr, length, prot, flags, fd))
    {
        guard++;
        pthread_mutex_lock(&lock);
        void * p = container_new(length, 1);
        pthread_mutex_unlock(&lock);
        guard--;
        if (p)
            return p;
    }
    else if (flags & MAP_FIXED)
        eject_overlapping(addr, length);
    return real_mmap(addr, length, prot, flags, fd, offset);
}

EXPORT void * mmap64(void * addr, size_t length, int prot, int flags, int fd, off_t offset)
    __attribute__((alias("mmap")));

EXPORT int munmap(void * addr, size_t length)
{
    RESOLVE();
    if (!guard && __atomic_load_n(&table_count, __ATOMIC_RELAXED))
    {
        size_t page = (size_t)sysconf(_SC_PAGESIZE);
        size_t rounded = (length + page - 1) & ~(page - 1);
        guard++;
        pthread_mutex_lock(&lock);
        ssize_t i = find_base(addr);
        if (i >= 0 && rounded >= ((table[i].requested + page - 1) & ~(page - 1)) &&
            rounded <= table[i].container->length)
        {
            // The whole mapping the program asked for (container padding included).
            int result = 0;
            if (forked_child)
            {
                result = real_munmap(table[i].container->base, table[i].container->length);
                table[i] = table[--table_count];
            }
            else
                entry_destroy((size_t)i);
            pthread_mutex_unlock(&lock);
            guard--;
            return result;
        }
        pthread_mutex_unlock(&lock);
        guard--;
        eject_overlapping(addr, length);   // partial unmap: release tracking, then unmap normally
    }
    reservation_drop(addr, length);
    return real_munmap(addr, length);
}

EXPORT void * mremap(void * old, size_t old_length, size_t new_length, int flags, ...)
{
    void * new_address = NULL;
    RESOLVE();
    if (flags & MREMAP_FIXED)
    {
        va_list args;
        va_start(args, flags);
        new_address = va_arg(args, void *);
        va_end(args);
        eject_overlapping(new_address, new_length);
    }
    eject_overlapping(old, old_length);
    reservation_drop(old, old_length);
    return (flags & MREMAP_FIXED) ? real_mremap(old, old_length, new_length, flags, new_address)
                                  : real_mremap(old, old_length, new_length, flags);
}

// [SIGNALS] =============================
EXPORT int sigaction(int signum, const struct sigaction * act, struct sigaction * old)
{
    RESOLVE();
    if (signum == SIGSEGV && act != NULL && !guard && __atomic_load_n(&reclaim_owned, __ATOMIC_RELAXED))
    {
        // Keep the sampling handler installed; remember the program's request for later.
        pthread_mutex_lock(&lock);
        if (old)
            *old = app_segv_pending ? app_segv : (struct sigaction){ 0 };
        app_segv = *act;
        app_segv_pending = 1;
        ++st.swallowed_sigsegv;
        pthread_mutex_unlock(&lock);
        return 0;
    }
    return real_sigaction(signum, act, old);
}

EXPORT sighandler_t signal(int signum, sighandler_t handler)
{
    struct sigaction act = { 0 }, old;
    act.sa_handler = handler;
    sigemptyset(&act.sa_mask);
    act.sa_flags = SA_RESTART;
    if (sigaction(signum, &act, &old) != 0)
        return SIG_ERR;
    return old.sa_handler;
}
