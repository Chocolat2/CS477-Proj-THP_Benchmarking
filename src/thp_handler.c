// file: thp_handler.c
# define _GNU_SOURCE
# include "thp_handler.h"

// Linux UAPI and libraries (C99)
# include <errno.h>
# include <linux/userfaultfd.h>
# include <poll.h>
# include <sched.h>
# include <signal.h>
# include <stdlib.h>
# include <string.h>
# include <sys/eventfd.h>
# include <sys/ioctl.h>
# include <sys/mman.h>
# include <time.h>
# include <unistd.h>

// Synchronous collapse was introduced in Linux 6.1; older kernels return an error.
# ifndef MADV_COLLAPSE
# define MADV_COLLAPSE 25
# endif
// Proactive reclaim of a range (Linux 5.4); needs swap to free anonymous memory.
# ifndef MADV_PAGEOUT
# define MADV_PAGEOUT 21
# endif

// [CONFIGURATION] =======================
// Defaults from the E13 threshold sweep (thp_study finding 17); 384 / 256 before.
size_t THP_DENSITY_THRESHOLD_PAGES = 256;
size_t THP_RUN_THRESHOLD_PAGES = 64;
size_t THP_COLLAPSE_RETRIES = 3;
// Burst-aware promotion (E13 prototype). When most consecutive first touches land in different
// regions (an interleaved fill, e.g. random order), every region fills at the same pace and
// crosses the density threshold at the same moment, queueing one large collapse burst at the
// end of population. While the fault stream is interleaved, THP_BURST_EARLY_PERCENT != 0 lowers
// the density threshold to that percentage, so promotions start during population instead.
// THP_PROMOTION_CPU >= 0 pins the promotion thread to that CPU. Both are off by default.
size_t THP_BURST_EARLY_PERCENT = 0;
long THP_PROMOTION_CPU = -1;
// A collapse that still fails with EAGAIN after THP_COLLAPSE_RETRIES is put back in the queue
// up to this many times, with an exponential backoff (1 ms doubling, at most 64 ms), instead of
// leaving the region at 4 KiB pages. EAGAIN means a transient conflict, e.g. the application
// faulting or unregistering a neighbouring region concurrently. 0 restores the old behaviour.
size_t THP_COLLAPSE_REQUEUES = 8;
# define THP_REQUEUE_BACKOFF_FIRST_NS UINT64_C(1000000)
# define THP_REQUEUE_BACKOFF_MAX_NS UINT64_C(64000000)
// First touches per detector window; interleaved means more than half of them switch region.
# define THP_BURST_WINDOW 64
size_t THP_RECLAIM_INTERVAL_MS = 100;
size_t THP_RECLAIM_COLD_EPOCHS = 10;
size_t THP_RECLAIM_ZERO_THRESHOLD_PAGES = 256;
// Promoted regions are rescanned for all-zero subpages every this many epochs.
# define THP_RECLAIM_ZERO_SCAN_PERIOD 10
// [CONFIGURATION] ENDs ==================

// [INTERNAL STATE] ======================
// The container mutex protects the queue, counters and all region state changes.
// Only the fault thread uses uffd after startup. The worker never resolves faults.
// TODO: make the namings more intuitive
struct thp_handler
{
    struct thp_container * container;
    size_t * queue;              /* [promotion_thread] ring of region_count entries; a region is queued at most once at a time */
    struct thp_requeue * requeue; /* [promotion_thread] per region: earliest retry time and requeue count */
    size_t queue_head;
    size_t queue_tail;
    pthread_cond_t work_ready;   /* [promotion_thread] */
    pthread_t fault_thread;      /* fault thread: uffd handler, worked on file descriptors (fd), signalled using stop_fd */
    pthread_t promotion_thread;  /* HP promotion thread: worked on queue, signalled using worker_stop, driven by work_ready (condition) */
    int stop_fd;                 /* [fault_thread] stop signal */
    int fault_started;           /* [fault_thread] if is running */
    int promotion_started;       /* [promotion_thread] if is running */
    int worker_stop;             /* [promotion_thread] stop signal */
    int stopped;                 /* overall handler running status */
    pthread_t reclaim_thread;    /* selective_reclaim: access sampling, zero shrink, cold demotion */
    pthread_cond_t reclaim_wake; /* [reclaim_thread] CLOCK_MONOTONIC timed epochs, signalled on stop */
    int reclaim_cond_ready;      /* reclaim_wake initialised */
    int reclaim_started;         /* [reclaim_thread] if is running */
    int reclaim_stop;            /* [reclaim_thread] stop signal (container mutex) */
    int signal_installed;        /* SIGSEGV sampling handler installed by this handler */
    int collapsing;              /* promotion thread is inside MADV_HUGEPAGE/MADV_COLLAPSE (container mutex) */
    int reclaim_busy;            /* reclaim pass in progress: promotion waits, avoiding VMA churn during collapse */
    pthread_cond_t reclaim_idle; /* signalled when a reclaim pass ends */
    size_t burst_last_region;    /* burst detector: region of the previous first touch (container mutex) */
    size_t burst_faults;         /* burst detector: first touches in the current window */
    size_t burst_switches;       /* burst detector: region switches in the current window */
    int burst_interleaved;       /* burst detector: verdict of the last complete window */
    struct thp_handler_stats stats;
};

// Per-region retry bookkeeping for EAGAIN requeues (container mutex).
struct thp_requeue
{
    uint64_t retry_at_ns;        // CLOCK_MONOTONIC; the region is not collapsed again before this
    size_t count;                // requeues so far
};

// [SAMPLING STATE] ======================
// The SIGSEGV handler cannot take locks, so it reaches the one sampled container through
// an atomic pointer and touches only atomic region fields and async-signal-safe syscalls.
static struct thp_container * _sampled_container = NULL;
static struct sigaction _previous_segv;
static size_t _sampling_faults = 0;
static size_t _shrink_waits = 0;

// [INTERNAL API] (forward declarations) ==
static uint64_t _elapsed_ns(const struct timespec * start, const struct timespec * end);
static uint64_t _now_ns(void);
static int _handle_fault(struct thp_handler * handler, const struct uffd_msg * message);
static void * _fault_main(void * argument);
static void * _promotion_main(void * argument);
static void _segv(int signum, siginfo_t * info, void * context);
static void _wait_inflight(struct thp_region * region);
static int _sample_begin(struct thp_container * container, size_t index);
static int _sample_end(struct thp_container * container, size_t index, int * failure);
static size_t _shrink(struct thp_container * container, size_t index, int * failure);
static void * _reclaim_main(void * argument);

// CLOCK_MONOTONIC timestamps avoid wall-clock corrections during measurements.
static uint64_t _elapsed_ns(const struct timespec * start, const struct timespec * end)
{
    return (uint64_t)(end->tv_sec - start->tv_sec) * UINT64_C(1000000000) +
           (uint64_t)end->tv_nsec - (uint64_t)start->tv_nsec;
}

static uint64_t _now_ns(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

// Resolve one event, update its bitmap, and unregister before publishing promotion work.
static int _handle_fault(struct thp_handler * handler, const struct uffd_msg * message)
{
    struct thp_container * container = handler->container;
    struct thp_region * region;
    struct uffdio_zeropage zero =
    {
        0
    };
    struct uffdio_range range;
    uintptr_t address;
    size_t offset;
    size_t region_index;
    size_t page_index;
    size_t density;
    int failure = 0;
    int result;

    // Unexpected events cannot safely be treated as missing-page faults.
    if (message->event != UFFD_EVENT_PAGEFAULT ||
        (message->arg.pagefault.flags & (UFFD_PAGEFAULT_FLAG_WP | UFFD_PAGEFAULT_FLAG_MINOR)))
        return EPROTO;
    address = (uintptr_t)message->arg.pagefault.address;
    if (address < (uintptr_t)container->base || address - (uintptr_t)container->base >= container->length)
        return EFAULT;
    offset = address - (uintptr_t)container->base;
    region_index = offset / container->region_bytes;
    page_index = (offset % container->region_bytes) / container->base_page_bytes;

    pthread_mutex_lock(&container->mutex);
    ++handler->stats.fault_events;
    region = &container->regions[region_index];
    // A stale event can outlive unregistering its region. Wake any remaining waiter
    // explicitly; it will retry using ordinary kernel faults without repopulating it.
    if (region->state != THP_TRACKING)
    {
        ++handler->stats.stale_events;
        range.start = address & ~(uintptr_t)(container->base_page_bytes - 1);
        range.len = container->base_page_bytes;
        do
            result = ioctl(container->uffd, UFFDIO_WAKE, &range);
        while (result < 0 && errno == EINTR);
        failure = result == 0 ? 0 : errno;
        pthread_mutex_unlock(&container->mutex);
        return failure;
    }
    zero.range.start = address & ~(uintptr_t)(container->base_page_bytes - 1);
    zero.range.len = container->base_page_bytes;
    do
        result = ioctl(container->uffd, UFFDIO_ZEROPAGE, &zero);
    while (result < 0 && errno == EINTR);
    if (result < 0)
    {
        failure = errno;
        // A duplicate event may refer to a page already resolved by an earlier event.
        if (failure == EEXIST)
        {
            do
                result = ioctl(container->uffd, UFFDIO_WAKE, &zero.range);
            while (result < 0 && errno == EINTR);
            failure = result == 0 ? 0 : errno;
        }
    }
    if (failure == 0)
    {
        result = thp_container_touch(container, region_index, page_index);
        if (result < 0)
            failure = errno;
        else if (result > 0)
            ++handler->stats.distinct_pages;
    }

    // Burst detector: count region switches over fixed windows of first touches.
    if (failure == 0)
    {
        if (region_index != handler->burst_last_region)
            ++handler->burst_switches;
        handler->burst_last_region = region_index;
        if (++handler->burst_faults == THP_BURST_WINDOW)
        {
            handler->burst_interleaved = handler->burst_switches * 2 > THP_BURST_WINDOW;
            handler->burst_faults = 0;
            handler->burst_switches = 0;
        }
    }
    density = THP_DENSITY_THRESHOLD_PAGES;
    if (THP_BURST_EARLY_PERCENT != 0 && handler->burst_interleaved)
    {
        density = density * THP_BURST_EARLY_PERCENT / 100;
        if (density == 0)
            density = 1;
    }

    // The mutex makes the state transition and queue publication atomic to the worker.
    if (failure == 0 && (region->touched_count >= density ||
                         region->max_contiguous_run >= THP_RUN_THRESHOLD_PAGES))
    {
        region->state = THP_UNREGISTERING;
        range.start = (uintptr_t)container->base + region_index * container->region_bytes;
        range.len = container->region_bytes;
        do
            result = ioctl(container->uffd, UFFDIO_UNREGISTER, &range);
        while (result < 0 && errno == EINTR);
        if (result < 0)
            failure = errno;
        else
        {
            // Resolve the hand-off before publishing work, including pending readers
            // of the shared zero page. UFFDIO_WAKE does not require registration.
            do
                result = ioctl(container->uffd, UFFDIO_WAKE, &range);
            while (result < 0 && errno == EINTR);
            if (result < 0)
                failure = errno;
        }
        if (failure == 0)
        {
            if (region->touched_count < THP_DENSITY_THRESHOLD_PAGES &&
                region->max_contiguous_run < THP_RUN_THRESHOLD_PAGES)
                ++handler->stats.early_promotions;
            region->state = THP_QUEUED_FOR_COLLAPSE;
            handler->queue[handler->queue_tail % container->region_count] = region_index;
            ++handler->queue_tail;
            pthread_cond_signal(&handler->work_ready);
        }
    }
    pthread_mutex_unlock(&container->mutex);
    return failure;
}

// Poll both the nonblocking userfaultfd and a dedicated shutdown eventfd.
static void * _fault_main(void * argument)
{
    struct thp_handler * handler = argument;
    struct thp_container * container = handler->container;
    struct pollfd descriptors[] =
    {
        { .fd = container->uffd, .events = POLLIN },
        { .fd = handler->stop_fd, .events = POLLIN }
    };
    struct uffd_msg message;
    ssize_t bytes;
    int failure = 0;

    // One message per iteration keeps shutdown responsive under a sustained fault load.
    for (;;)
    {
        if (poll(descriptors, sizeof(descriptors) / sizeof(descriptors[0]), -1) < 0)
        {
            if (errno == EINTR)
                continue;
            failure = errno;
            break;
        }
        if (descriptors[1].revents & POLLIN)
            break;
        if ((descriptors[0].revents | descriptors[1].revents) & (POLLERR | POLLHUP | POLLNVAL))
        {
            failure = EIO;
            break;
        }
        if (!(descriptors[0].revents & POLLIN))
            continue;
        bytes = read(container->uffd, &message, sizeof(message));
        if (bytes < 0 && (errno == EAGAIN || errno == EINTR))
            continue;
        if (bytes != (ssize_t)sizeof(message))
        {
            failure = bytes < 0 ? errno : EIO;
            break;
        }
        failure = _handle_fault(handler, &message);
        if (failure != 0)
            break;
    }
    // Never leave application threads blocked when the service fails or shuts down.
    pthread_mutex_lock(&container->mutex);
    if (failure != 0 && handler->stats.runtime_errno == 0)
        handler->stats.runtime_errno = failure;
    thp_container_release_registration(container);
    pthread_mutex_unlock(&container->mutex);
    return NULL;
}

// Collapse queued regions outside the metadata lock so fault resolution can continue.
static void * _promotion_main(void * argument)
{
    struct thp_handler * handler = argument;
    struct thp_container * container = handler->container;
    struct thp_region * region;
    struct timespec started;
    struct timespec ended;
    void * address;
    size_t index;
    size_t retries;
    size_t slot;
    size_t pick;
    size_t capacity = container->region_count;
    uint64_t elapsed;
    uint64_t now;
    uint64_t earliest;
    uint64_t backoff;
    struct timespec deadline;
    int failure;
    int result;
    int clock_failure;
    cpu_set_t cpus;

    // Optional: keep collapse work off the application's CPU (burst prototype).
    if (THP_PROMOTION_CPU >= 0)
    {
        CPU_ZERO(&cpus);
        CPU_SET((int)THP_PROMOTION_CPU, &cpus);
        result = pthread_setaffinity_np(pthread_self(), sizeof(cpus), &cpus);
        if (result != 0)
        {
            pthread_mutex_lock(&container->mutex);
            if (handler->stats.runtime_errno == 0)
                handler->stats.runtime_errno = result;
            pthread_mutex_unlock(&container->mutex);
        }
    }

    for (;;)
    {
        pthread_mutex_lock(&container->mutex);
        while (handler->queue_head == handler->queue_tail && !handler->worker_stop)
            pthread_cond_wait(&handler->work_ready, &container->mutex);
        if (handler->queue_head == handler->queue_tail && handler->worker_stop)
        {
            pthread_mutex_unlock(&container->mutex);
            break;
        }
        // mprotect sampling splits VMAs, which makes a concurrent MADV_COLLAPSE fail with EAGAIN.
        while (handler->reclaim_busy)
            pthread_cond_wait(&handler->reclaim_idle, &container->mutex);
        // Take the oldest entry whose backoff has expired (all of them while stopping).
        now = _now_ns();
        pick = handler->queue_tail;
        earliest = UINT64_MAX;
        for (slot = handler->queue_head; slot != handler->queue_tail; ++slot)
        {
            index = handler->queue[slot % capacity];
            if (handler->worker_stop || handler->requeue[index].retry_at_ns <= now)
            {
                pick = slot;
                break;
            }
            if (handler->requeue[index].retry_at_ns < earliest)
                earliest = handler->requeue[index].retry_at_ns;
        }
        if (pick == handler->queue_tail)
        {
            // Every queued region is backing off: sleep until the first is due or new work arrives.
            clock_gettime(CLOCK_REALTIME, &deadline);
            backoff = earliest - now;
            deadline.tv_sec += (time_t)(backoff / UINT64_C(1000000000));
            deadline.tv_nsec += (long)(backoff % UINT64_C(1000000000));
            if (deadline.tv_nsec >= 1000000000L)
            {
                ++deadline.tv_sec;
                deadline.tv_nsec -= 1000000000L;
            }
            pthread_cond_timedwait(&handler->work_ready, &container->mutex, &deadline);
            pthread_mutex_unlock(&container->mutex);
            continue;
        }
        // Remove the picked entry; entries before it keep their order.
        index = handler->queue[pick % capacity];
        for (slot = pick; slot != handler->queue_head; --slot)
            handler->queue[slot % capacity] = handler->queue[(slot - 1) % capacity];
        ++handler->queue_head;
        region = &container->regions[index];
        region->state = THP_COLLAPSING;
        handler->collapsing = 1;
        pthread_mutex_unlock(&container->mutex);

        // Clearing VM_NOHUGEPAGE is legal only after this region is unregistered.
        address = (unsigned char * )container->base + index * container->region_bytes;
        result = madvise(address, container->region_bytes, MADV_HUGEPAGE);
        failure = result == 0 ? 0 : errno;
        retries = 0;
        if (failure == 0)
        {
            for (;;)
            {
                clock_failure = clock_gettime(CLOCK_MONOTONIC, &started) != 0 ? errno : 0;
                result = madvise(address, container->region_bytes, MADV_COLLAPSE);
                failure = result == 0 ? 0 : errno;
                if (clock_gettime(CLOCK_MONOTONIC, &ended) != 0)
                    clock_failure = errno;
                elapsed = clock_failure == 0 ? _elapsed_ns(&started, &ended) : 0;

                // Track failed attempts too; clock failures invalidate timing results.
                pthread_mutex_lock(&container->mutex);
                ++region->collapse_attempts;
                region->collapse_ns += elapsed;
                ++handler->stats.collapse_attempts;
                handler->stats.collapse_ns += elapsed;
                if (failure != 0)
                    ++handler->stats.collapse_failures;
                if (clock_failure != 0 && handler->stats.runtime_errno == 0)
                    handler->stats.runtime_errno = clock_failure;
                pthread_mutex_unlock(&container->mutex);
                if (failure != EAGAIN || retries == THP_COLLAPSE_RETRIES)
                    break;
                ++retries;
            }
        }
        // Selected regions remain eligible for background THP promotion after failure.
        // Observe real THP coverage separately; this state records the explicit syscall.
        pthread_mutex_lock(&container->mutex);
        if (failure == EAGAIN && !handler->worker_stop && handler->requeue[index].count < THP_COLLAPSE_REQUEUES)
        {
            // Transient conflict: try again later instead of giving up on the region.
            backoff = THP_REQUEUE_BACKOFF_FIRST_NS << handler->requeue[index].count;
            if (backoff > THP_REQUEUE_BACKOFF_MAX_NS)
                backoff = THP_REQUEUE_BACKOFF_MAX_NS;
            ++handler->requeue[index].count;
            handler->requeue[index].retry_at_ns = _now_ns() + backoff;
            region->state = THP_QUEUED_FOR_COLLAPSE;
            handler->queue[handler->queue_tail % capacity] = index;
            ++handler->queue_tail;
            ++handler->stats.requeued_collapses;
            handler->collapsing = 0;
            pthread_mutex_unlock(&container->mutex);
            continue;
        }
        region->collapse_result = result;
        region->collapse_errno = failure;
        region->state = failure == 0 ? THP_PROMOTED : THP_COLLAPSE_FAILED;
        handler->collapsing = 0;
        if (failure == 0)
            ++handler->stats.promoted_regions;
        else
            ++handler->stats.failed_regions;
        pthread_mutex_unlock(&container->mutex);
    }
    return NULL;
}

// [RECLAIM] =============================
// Access sampling (selective_reclaim). A promoted, PMD-aligned region is set to PROT_NONE
// for one epoch; mprotect on a whole huge PMD keeps the huge mapping. The first access
// raises SIGSEGV, the handler wins a CAS on region->guard and restores PROT_READ|WRITE.
// region->inflight counts handlers between their guard check and their mprotect, so the
// reclaim thread never changes protection underneath a handler that is about to restore it.
static void _segv(int signum, siginfo_t * info, void * context)
{
    struct thp_container * container = __atomic_load_n(&_sampled_container, __ATOMIC_ACQUIRE);
    uintptr_t address = (uintptr_t)info->si_addr;
    struct thp_region * region;
    unsigned char * start;
    size_t index;
    int expected;
    int saved = errno;

    if (container != NULL && address >= (uintptr_t)container->base &&
        address - (uintptr_t)container->base < container->length)
    {
        index = (address - (uintptr_t)container->base) / container->region_bytes;
        region = &container->regions[index];
        start = (unsigned char * )container->base + index * container->region_bytes;
        __atomic_add_fetch(&region->inflight, 1, __ATOMIC_SEQ_CST);
        expected = THP_GUARD_SAMPLING;
        if (__atomic_compare_exchange_n(&region->guard, &expected, THP_GUARD_NONE, 0,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            // Restoring access must not fail silently: a PROT_NONE region would livelock.
            if (mprotect(start, container->region_bytes, PROT_READ | PROT_WRITE) != 0)
                abort();
            __atomic_add_fetch(&_sampling_faults, 1, __ATOMIC_RELAXED);
            __atomic_sub_fetch(&region->inflight, 1, __ATOMIC_SEQ_CST);
        }
        else
        {
            __atomic_sub_fetch(&region->inflight, 1, __ATOMIC_SEQ_CST);
            if (expected == THP_GUARD_SHRINKING)
            {
                // A write during a zero-subpage shrink waits; reads never fault (PROT_READ).
                __atomic_add_fetch(&_shrink_waits, 1, __ATOMIC_RELAXED);
                while (__atomic_load_n(&region->guard, __ATOMIC_SEQ_CST) == THP_GUARD_SHRINKING)
                    sched_yield();
            }
            else
                sched_yield(); // protection change in flight; retry the access
        }
        errno = saved;
        return;
    }
    // Not an arena sampling fault: defer to the previous disposition.
    if ((_previous_segv.sa_flags & SA_SIGINFO) && _previous_segv.sa_sigaction != NULL)
        _previous_segv.sa_sigaction(signum, info, context);
    else if (_previous_segv.sa_handler == SIG_DFL || _previous_segv.sa_handler == SIG_IGN)
    {
        // Re-executing the faulting instruction now raises the default action.
        signal(signum, SIG_DFL);
    }
    else
        _previous_segv.sa_handler(signum);
    errno = saved;
}

// Wait until no signal handler is between its guard check and its mprotect.
static void _wait_inflight(struct thp_region * region)
{
    while (__atomic_load_n(&region->inflight, __ATOMIC_SEQ_CST) != 0)
        sched_yield();
}

// Start one sampling epoch for an unguarded promoted region.
static int _sample_begin(struct thp_container * container, size_t index)
{
    struct thp_region * region = &container->regions[index];
    unsigned char * start = (unsigned char * )container->base + index * container->region_bytes;

    _wait_inflight(region);
    // Protect first, publish second: a fault in between sees GUARD_NONE and simply retries.
    if (mprotect(start, container->region_bytes, PROT_NONE) != 0)
        return errno;
    __atomic_store_n(&region->guard, THP_GUARD_SAMPLING, __ATOMIC_SEQ_CST);
    region->sampled = 1;
    return 0;
}

// End an epoch. Returns 1 if the region stayed idle (this thread reclaimed the guard and
// restored access), 0 if an access already restored it.
static int _sample_end(struct thp_container * container, size_t index, int * failure)
{
    struct thp_region * region = &container->regions[index];
    unsigned char * start = (unsigned char * )container->base + index * container->region_bytes;
    int expected = THP_GUARD_SAMPLING;

    if (!__atomic_compare_exchange_n(&region->guard, &expected, THP_GUARD_NONE, 0,
                                     __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return 0;
    if (mprotect(start, container->region_bytes, PROT_READ | PROT_WRITE) != 0)
        *failure = errno;
    return 1;
}

// Release the all-zero subpages of a promoted region when at least the threshold are zero.
// The region is PROT_READ meanwhile, so no write can land between the zero check and the
// MADV_DONTNEED; a later read of a released page still returns zeroes (private anonymous).
// Returns the number of released subpages.
static size_t _shrink(struct thp_container * container, size_t index, int * failure)
{
    struct thp_region * region = &container->regions[index];
    unsigned char * start = (unsigned char * )container->base + index * container->region_bytes;
    size_t pages = container->region_bytes / container->base_page_bytes;
    size_t words = container->base_page_bytes / sizeof(uint64_t);
    size_t zero = 0;
    size_t released = 0;
    size_t page;
    size_t word;
    size_t run;
    size_t longest;
    const uint64_t * values;
    unsigned char * zero_map;
    int expected = THP_GUARD_NONE;

    zero_map = calloc(pages, 1);
    if (zero_map == NULL)
    {
        *failure = ENOMEM;
        return 0;
    }
    if (!__atomic_compare_exchange_n(&region->guard, &expected, THP_GUARD_SHRINKING, 0,
                                     __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
    {
        free(zero_map);
        return 0;
    }
    _wait_inflight(region);
    if (mprotect(start, container->region_bytes, PROT_READ) != 0)
    {
        *failure = errno;
        __atomic_store_n(&region->guard, THP_GUARD_NONE, __ATOMIC_SEQ_CST);
        free(zero_map);
        return 0;
    }
    for (page = 0; page < pages; ++page)
    {
        values = (const uint64_t * )(start + page * container->base_page_bytes);
        for (word = 0; word < words && values[word] == 0; ++word)
            ;
        if (word == words)
        {
            zero_map[page] = 1;
            ++zero;
        }
    }
    // Shrink only a region that would no longer be promoted: otherwise reclaim undoes promotions
    // the policy just made (with 256 / 64, a region promoted by its run can be 7/8 zero).
    // A zero threshold means that trigger is disabled (sweep builds), so it never keeps a region.
    for (page = 0, run = 0, longest = 0; page < pages; ++page)
    {
        run = zero_map[page] ? 0 : run + 1;
        if (run > longest)
            longest = run;
    }
    if (zero >= THP_RECLAIM_ZERO_THRESHOLD_PAGES &&
        (THP_DENSITY_THRESHOLD_PAGES == 0 || pages - zero < THP_DENSITY_THRESHOLD_PAGES) &&
        (THP_RUN_THRESHOLD_PAGES == 0 || longest < THP_RUN_THRESHOLD_PAGES))
    {
        // Coalesce runs of zero pages into one madvise each.
        for (page = 0; page < pages && *failure == 0; page += run)
        {
            for (run = 0; page + run < pages && zero_map[page + run] == zero_map[page]; ++run)
                ;
            if (!zero_map[page])
                continue;
            if (madvise(start + page * container->base_page_bytes, run * container->base_page_bytes,
                        MADV_DONTNEED) != 0)
                *failure = errno;
            else
                released += run;
        }
        // Keep khugepaged from re-collapsing the released holes (max_ptes_none defaults to 511).
        if (*failure == 0 && madvise(start, container->region_bytes, MADV_NOHUGEPAGE) != 0)
            *failure = errno;
    }
    // Restore access before releasing waiting writers; they re-fault a fresh zero page if needed.
    if (mprotect(start, container->region_bytes, PROT_READ | PROT_WRITE) != 0)
        abort();
    __atomic_store_n(&region->guard, THP_GUARD_NONE, __ATOMIC_SEQ_CST);
    free(zero_map);
    return released;
}

// One pass per epoch over promoted regions: close the previous epoch, demote regions idle
// for THP_RECLAIM_COLD_EPOCHS, shrink mostly-zero regions, then open the next epoch.
static void * _reclaim_main(void * argument)
{
    struct thp_handler * handler = argument;
    struct thp_container * container = handler->container;
    struct thp_region * region;
    struct timespec deadline;
    struct timespec started;
    struct timespec ended;
    unsigned char * start;
    enum thp_region_state state;
    size_t index;
    size_t released;
    int idle;
    int failure = 0;
    int action;
    int result;

    for (;;)
    {
        clock_gettime(CLOCK_MONOTONIC, &deadline);
        deadline.tv_sec += (time_t)(THP_RECLAIM_INTERVAL_MS / 1000);
        deadline.tv_nsec += (long)(THP_RECLAIM_INTERVAL_MS % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L)
        {
            deadline.tv_nsec -= 1000000000L;
            ++deadline.tv_sec;
        }
        pthread_mutex_lock(&container->mutex);
        while (!handler->reclaim_stop &&
               pthread_cond_timedwait(&handler->reclaim_wake, &container->mutex, &deadline) != ETIMEDOUT)
            ;
        if (handler->reclaim_stop)
        {
            pthread_mutex_unlock(&container->mutex);
            break;
        }
        // Promotion has priority: skip the pass while collapses are queued or running.
        if (handler->queue_head != handler->queue_tail || handler->collapsing)
        {
            ++handler->stats.skipped_epochs;
            pthread_mutex_unlock(&container->mutex);
            continue;
        }
        handler->reclaim_busy = 1;
        pthread_mutex_unlock(&container->mutex);

        clock_gettime(CLOCK_MONOTONIC, &started);
        for (index = 0; index < container->region_count && failure == 0; ++index)
        {
            region = &container->regions[index];
            start = (unsigned char * )container->base + index * container->region_bytes;
            pthread_mutex_lock(&container->mutex);
            state = region->state;
            pthread_mutex_unlock(&container->mutex);
            if (state == THP_DEMOTED)
            {
                // Keep sampling demoted regions; sustained use brings the huge page back.
                // A hot region's guard was already reset by the signal handler, so whether an
                // epoch is open must come from the reclaimer's own flag, not from the guard.
                idle = region->sampled ? _sample_end(container, index, &failure) : -1;
                region->sampled = 0;
                pthread_mutex_lock(&container->mutex);
                if (idle == 0)
                    ++region->hot_epochs;
                else if (idle == 1)
                    region->hot_epochs = 0;
                action = region->hot_epochs >= THP_RECLAIM_COLD_EPOCHS;
                pthread_mutex_unlock(&container->mutex);
                if (failure != 0)
                    break;
                if (action)
                {
                    result = madvise(start, container->region_bytes, MADV_HUGEPAGE) == 0 &&
                             madvise(start, container->region_bytes, MADV_COLLAPSE) == 0 ? 0 : errno;
                    pthread_mutex_lock(&container->mutex);
                    region->hot_epochs = 0;
                    if (result == 0)
                    {
                        region->state = THP_PROMOTED;
                        region->idle_epochs = 0;
                        ++handler->stats.repromoted_regions;
                    }
                    else
                    {
                        region->reclaim_errno = result;
                        ++handler->stats.reclaim_failures;
                    }
                    pthread_mutex_unlock(&container->mutex);
                }
                failure = _sample_begin(container, index);
                continue;
            }
            if (state != THP_PROMOTED)
                continue;
            idle = region->sampled ? _sample_end(container, index, &failure) : -1;
            region->sampled = 0;
            action = 0;
            pthread_mutex_lock(&container->mutex);
            if (idle == 1)
                ++region->idle_epochs;
            else if (idle == 0)
                region->idle_epochs = 0;
            if (region->idle_epochs >= THP_RECLAIM_COLD_EPOCHS)
                action = 1; // demote
            else if (region->scan_age == 0)
                action = 2; // zero scan
            region->scan_age = (region->scan_age + 1) % THP_RECLAIM_ZERO_SCAN_PERIOD;
            pthread_mutex_unlock(&container->mutex);
            if (failure != 0)
                break;

            if (action == 1)
            {
                // Non-destructive: dirty pages go to swap; without swap nothing is freed.
                if (madvise(start, container->region_bytes, MADV_PAGEOUT) != 0 ||
                    madvise(start, container->region_bytes, MADV_NOHUGEPAGE) != 0)
                {
                    pthread_mutex_lock(&container->mutex);
                    region->reclaim_errno = errno;
                    ++handler->stats.reclaim_failures;
                    pthread_mutex_unlock(&container->mutex);
                    continue;
                }
                pthread_mutex_lock(&container->mutex);
                region->state = THP_DEMOTED;
                region->idle_epochs = 0;
                region->hot_epochs = 0;
                ++handler->stats.demoted_regions;
                pthread_mutex_unlock(&container->mutex);
                failure = _sample_begin(container, index);
                continue;
            }
            if (action == 2)
            {
                released = _shrink(container, index, &failure);
                pthread_mutex_lock(&container->mutex);
                ++handler->stats.zero_scans;
                if (failure != 0)
                {
                    region->reclaim_errno = failure;
                    ++handler->stats.reclaim_failures;
                    failure = 0; // a failed shrink leaves the region intact and accessible
                }
                if (released != 0)
                {
                    region->state = THP_SHRUNK;
                    region->shrunk_pages += released;
                    ++handler->stats.shrunk_regions;
                    handler->stats.shrunk_pages += released;
                }
                pthread_mutex_unlock(&container->mutex);
                if (released != 0)
                    continue;
            }
            failure = _sample_begin(container, index);
        }
        clock_gettime(CLOCK_MONOTONIC, &ended);
        pthread_mutex_lock(&container->mutex);
        handler->reclaim_busy = 0;
        pthread_cond_broadcast(&handler->reclaim_idle);
        ++handler->stats.reclaim_epochs;
        handler->stats.reclaim_ns += _elapsed_ns(&started, &ended);
        if (failure != 0 && handler->stats.runtime_errno == 0)
            handler->stats.runtime_errno = failure;
        pthread_mutex_unlock(&container->mutex);
        if (failure != 0)
            break;
    }
    // Leave every region accessible before the signal handler is removed.
    for (index = 0; index < container->region_count; ++index)
        if (__atomic_load_n(&container->regions[index].guard, __ATOMIC_SEQ_CST) == THP_GUARD_SAMPLING)
            _sample_end(container, index, &failure);
    if (failure != 0)
    {
        pthread_mutex_lock(&container->mutex);
        if (handler->stats.runtime_errno == 0)
            handler->stats.runtime_errno = failure;
        pthread_mutex_unlock(&container->mutex);
    }
    return NULL;
}

// [PUBLIC API] ==========================
// Attach exactly one service to a registered container, then start both threads.
int thp_handler_start(struct thp_handler ** output, struct thp_container * container)
{
    struct thp_handler * handler;
    int failure;

    if (output == NULL || *output != NULL || container == NULL ||
        THP_DENSITY_THRESHOLD_PAGES == 0 || THP_DENSITY_THRESHOLD_PAGES > container->region_bytes / container->base_page_bytes ||
        THP_RUN_THRESHOLD_PAGES == 0 || THP_RUN_THRESHOLD_PAGES > container->region_bytes / container->base_page_bytes)
    {
        errno = EINVAL;
        return -1;
    }
    // Ordinary kernel policies must never acquire fault or promotion threads.
    if (!THP_POLICY_TRACKED(container->policy))
    {
        errno = ENOTSUP;
        return -1;
    }
    if (container->policy == THP_POLICY_SELECTIVE_RECLAIM &&
        (THP_RECLAIM_INTERVAL_MS == 0 || THP_RECLAIM_COLD_EPOCHS == 0 || THP_RECLAIM_ZERO_THRESHOLD_PAGES == 0 ||
         THP_RECLAIM_ZERO_THRESHOLD_PAGES > container->region_bytes / container->base_page_bytes))
    {
        errno = EINVAL;
        return -1;
    }
    // Claim the container before allocating thread state; it cannot be destroyed now.
    pthread_mutex_lock(&container->mutex);
    if (container->handler_attached || container->uffd < 0)
    {
        failure = container->handler_attached ? EBUSY : EINVAL;
        pthread_mutex_unlock(&container->mutex);
        errno = failure;
        return -1;
    }
    container->handler_attached = 1;
    pthread_mutex_unlock(&container->mutex);
    handler = calloc(1, sizeof(*handler));
    if (handler == NULL)
    {
        pthread_mutex_lock(&container->mutex);
        container->handler_attached = 0;
        pthread_mutex_unlock(&container->mutex);
        return -1;
    }
    handler->container = container;
    handler->stop_fd = -1;
    handler->fault_started = 0;
    handler->promotion_started = 0;
    handler->worker_stop = 0;
    handler->stopped = 0;
    failure = pthread_cond_init(&handler->work_ready, NULL);
    if (failure == 0)
    {
        failure = pthread_cond_init(&handler->reclaim_idle, NULL);
        if (failure != 0)
            pthread_cond_destroy(&handler->work_ready);
    }
    if (failure != 0)
    {
        free(handler);
        pthread_mutex_lock(&container->mutex);
        container->handler_attached = 0;
        pthread_mutex_unlock(&container->mutex);
        errno = failure;
        return -1;
    }

    // The queue is bounded by region count because no region can be queued twice at a time.
    handler->queue = calloc(container->region_count, sizeof(*handler->queue));
    handler->requeue = calloc(container->region_count, sizeof(*handler->requeue));
    failure = handler->queue == NULL || handler->requeue == NULL ? ENOMEM : 0;
    if (failure == 0)
    {
        handler->stop_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (handler->stop_fd < 0)
            failure = errno;
    }
    if (failure == 0)
    {
        failure = pthread_create(&handler->promotion_thread, NULL, _promotion_main, handler);
        handler->promotion_started = failure == 0;
    }
    if (failure == 0)
    {
        failure = pthread_create(&handler->fault_thread, NULL, _fault_main, handler);
        handler->fault_started = failure == 0;
    }
    if (failure == 0 && container->policy == THP_POLICY_SELECTIVE_RECLAIM)
    {
        pthread_condattr_t attributes;
        struct sigaction action;
        struct thp_container * expected = NULL;

        failure = pthread_condattr_init(&attributes);
        if (failure == 0)
        {
            failure = pthread_condattr_setclock(&attributes, CLOCK_MONOTONIC);
            if (failure == 0)
                failure = pthread_cond_init(&handler->reclaim_wake, &attributes);
            handler->reclaim_cond_ready = failure == 0;
            pthread_condattr_destroy(&attributes);
        }
        // One sampled container per process: the signal handler has a single target.
        if (failure == 0 && !__atomic_compare_exchange_n(&_sampled_container, &expected, container, 0,
                                                          __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            failure = EBUSY;
        if (failure == 0)
        {
            memset(&action, 0, sizeof(action));
            action.sa_sigaction = _segv;
            action.sa_flags = SA_SIGINFO | SA_RESTART;
            sigemptyset(&action.sa_mask);
            if (sigaction(SIGSEGV, &action, &_previous_segv) != 0)
            {
                failure = errno;
                __atomic_store_n(&_sampled_container, NULL, __ATOMIC_SEQ_CST);
            }
            else
                handler->signal_installed = 1;
        }
        if (failure == 0)
        {
            failure = pthread_create(&handler->reclaim_thread, NULL, _reclaim_main, handler);
            handler->reclaim_started = failure == 0;
        }
    }
    if (failure != 0)
    {
        thp_handler_destroy(&handler);
        errno = failure;
        return -1;
    }
    *output = handler;
    return 0;
}

// Snapshot counters under the same lock used for queue and region state changes.
int thp_handler_snapshot(struct thp_handler * handler, struct thp_handler_stats * stats)
{
    if (handler == NULL || stats == NULL)
    {
        errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&handler->container->mutex);
    *stats = handler->stats;
    pthread_mutex_unlock(&handler->container->mutex);
    if (handler->container->policy == THP_POLICY_SELECTIVE_RECLAIM)
    {
        stats->sampling_faults = __atomic_load_n(&_sampling_faults, __ATOMIC_RELAXED);
        stats->shrink_waits = __atomic_load_n(&_shrink_waits, __ATOMIC_RELAXED);
    }
    return 0;
}

// Stop the producer before requesting that the consumer drain and exit.
int thp_handler_stop(struct thp_handler * handler)
{
    uint64_t signal_value = 1;
    int failure;

    if (handler == NULL)
    {
        errno = EINVAL;
        return -1;
    }
    if (!handler->stopped)
    {
        // Reclaim stops first: it leaves every sampled region accessible before exiting.
        if (handler->reclaim_started)
        {
            pthread_mutex_lock(&handler->container->mutex);
            handler->reclaim_stop = 1;
            pthread_cond_signal(&handler->reclaim_wake);
            pthread_mutex_unlock(&handler->container->mutex);
            failure = pthread_join(handler->reclaim_thread, NULL);
            if (failure != 0)
            {
                errno = failure;
                return -1;
            }
            handler->reclaim_started = 0;
        }
        if (handler->signal_installed)
        {
            sigaction(SIGSEGV, &_previous_segv, NULL);
            __atomic_store_n(&_sampled_container, NULL, __ATOMIC_SEQ_CST);
            handler->signal_installed = 0;
        }
        if (handler->fault_started)
        {
            // An eventfd wakes poll without cancellation or periodic polling delays.
            while (write(handler->stop_fd, &signal_value, sizeof(signal_value)) < 0)
            {
                if (errno == EINTR)
                    continue;
                if (errno == EAGAIN)
                    break;
                return -1;
            }
            failure = pthread_join(handler->fault_thread, NULL);
            if (failure != 0)
            {
                errno = failure;
                return -1;
            }
            handler->fault_started = 0;
        }
        if (handler->promotion_started)
        {
            pthread_mutex_lock(&handler->container->mutex);
            handler->worker_stop = 1;
            pthread_cond_signal(&handler->work_ready);
            pthread_mutex_unlock(&handler->container->mutex);
            failure = pthread_join(handler->promotion_thread, NULL);
            if (failure != 0)
            {
                errno = failure;
                return -1;
            }
            handler->promotion_started = 0;
        }
        handler->stopped = 1;
    }
    if (handler->stats.runtime_errno != 0)
    {
        errno = handler->stats.runtime_errno;
        return -1;
    }
    return 0;
}

// Free the service only after successful joins, preserving runtime errors for callers.
int thp_handler_destroy(struct thp_handler ** owner)
{
    struct thp_handler * handler;
    int failure;

    if (owner == NULL)
    {
        errno = EINVAL;
        return -1;
    }
    handler = *owner;
    if (handler == NULL)
        return 0;
    failure = thp_handler_stop(handler) == 0 ? 0 : errno;
    if (handler->fault_started || handler->promotion_started || handler->reclaim_started)
    {
        errno = failure;
        return -1;
    }
    if (handler->stop_fd >= 0)
        close(handler->stop_fd);
    pthread_cond_destroy(&handler->work_ready);
    pthread_cond_destroy(&handler->reclaim_idle);
    if (handler->reclaim_cond_ready)
        pthread_cond_destroy(&handler->reclaim_wake);
    free(handler->queue);
    free(handler->requeue);
    pthread_mutex_lock(&handler->container->mutex);
    handler->container->handler_attached = 0;
    pthread_mutex_unlock(&handler->container->mutex);
    free(handler);
    *owner = NULL;
    if (failure != 0)
    {
        errno = failure;
        return -1;
    }
    return 0;
}
