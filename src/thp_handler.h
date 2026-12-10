// file: thp_handler.h
# ifndef THP_HANDLER_H
# define THP_HANDLER_H

# include <stddef.h>
# include <stdint.h>
# include "thp_container.h"

// [CONFIGURATION] =======================
// Set these globals from sys_config before creating containers or starting threads.
// Do not modify configuration until all containers and handlers are destroyed.
// Counts are base pages, combined with OR; retries are additional EAGAIN attempts.
extern size_t THP_DENSITY_THRESHOLD_PAGES;
extern size_t THP_RUN_THRESHOLD_PAGES;
extern size_t THP_COLLAPSE_RETRIES;
// Burst-aware promotion prototype (E13): early density percentage while the fault stream is
// interleaved (0 = off), and the CPU for the promotion thread (-1 = inherit).
extern size_t THP_BURST_EARLY_PERCENT;
extern long THP_PROMOTION_CPU;
// EAGAIN collapses are requeued with backoff up to this many times (0 = give up after the retries).
extern size_t THP_COLLAPSE_REQUEUES;
// selective_reclaim only: sampling epoch length, idle epochs before MADV_PAGEOUT,
// and the number of all-zero subpages (>=) that makes a promoted region shrink.
extern size_t THP_RECLAIM_INTERVAL_MS;
extern size_t THP_RECLAIM_COLD_EPOCHS;
extern size_t THP_RECLAIM_ZERO_THRESHOLD_PAGES;
// [CONFIGURATION] ENDs ==================

// [STATISTICS] ==========================
// Counters describe observed first touches and explicit collapse syscalls only.
// A successful syscall does not guarantee a THP remains resident indefinitely.
struct thp_handler_stats
{
    size_t fault_events;
    size_t distinct_pages;
    size_t stale_events;
    size_t collapse_attempts;
    size_t collapse_failures; // failed MADV_COLLAPSE attempts, including retries
    size_t promoted_regions;
    size_t failed_regions; // includes MADV_HUGEPAGE advice failures
    uint64_t collapse_ns; // time inside MADV_COLLAPSE, including failed attempts
    // selective_reclaim counters (zero for plain selective)
    size_t reclaim_epochs;     // completed sampling epochs
    size_t sampling_faults;    // SIGSEGV hits that marked a sampled region hot
    size_t shrink_waits;       // writers that waited for a zero-subpage shrink
    size_t zero_scans;         // promoted regions scanned for all-zero subpages
    size_t early_promotions;   // burst prototype: regions queued below the normal thresholds
    size_t requeued_collapses; // collapses put back in the queue after EAGAIN (with backoff)
    size_t shrunk_regions;     // regions whose zero subpages were released
    size_t shrunk_pages;       // all-zero subpages released (MADV_DONTNEED)
    size_t demoted_regions;    // demotions: cold regions paged out (MADV_PAGEOUT), counted per event
    size_t repromoted_regions; // demoted regions collapsed again after THP_RECLAIM_COLD_EPOCHS hot epochs
    size_t skipped_epochs;     // epochs skipped because promotion collapses were pending
    size_t reclaim_failures;   // failed madvise calls in shrink/demote
    uint64_t reclaim_ns;       // time spent by the reclaim thread doing work (excludes sleeps)
    int runtime_errno; // nonzero means tracking failed; discard experiment results
};

// Opaque thread/queue owner; the container module owns mapping and metadata.
struct thp_handler;

// [PUBLIC API] ==========================
// Pass a newly registered, untouched container. Output must initially be NULL.
// Requires a selective policy; other policies return -1/ENOTSUP.
// THP_POLICY_SELECTIVE_RECLAIM also starts a reclaim thread and installs a process-wide
// SIGSEGV handler (chained to the previous one) used for access sampling. Only one
// reclaim handler may be active per process (EBUSY otherwise). While it runs, kernel
// accesses to the arena on behalf of the process (read/write syscalls on arena buffers)
// may fail with EFAULT during a sampling epoch; the evaluation workloads do not do this.
// Thresholds are base-page counts, combined with OR. Retries follow EAGAIN only.
// No JSON/configuration loading or global sysctl changes occur in either module.
int thp_handler_start(struct thp_handler ** output, struct thp_container * container);
// Obtain counters while the service threads are running or after stop.
int thp_handler_snapshot(struct thp_handler * handler, struct thp_handler_stats * stats);
// First join all application threads accessing the mapping, then stop the handler.
// Stops registration and drains queued collapses; does not unmap the container.
// Idempotent. Returns -1/errno for fatal tracking errors even after a clean stop.
int thp_handler_stop(struct thp_handler * handler);
// Stops, joins and frees the handler, then sets *handler to NULL and detaches it.
// On a tracking error resources are still freed if joins succeeded; returns -1.
// Destroy the container afterwards. Lifecycle calls must be serialised by the owner.
int thp_handler_destroy(struct thp_handler ** handler);

// A fatal handler error closes userfaultfd to release blocked application threads.
// Those threads can finish using ordinary faults, but resulting measurements are invalid.
// No cancellation: an in-progress synchronous kernel collapse must return before join.
// Typical ownership sequence (check all return values):
//   thp_container_create(&container, region_count, THP_POLICY_SELECTIVE);
//   thp_handler_start(&handler, container);
//   ... userspace workload accesses container->base; join all workload threads ...
//   thp_handler_stop(handler);
//   thp_handler_snapshot(handler, &stats);
//   struct thp_region region = { 0 };
//   thp_container_region(container, index, &region);
//   ... inspect the snapshot ...
//   thp_container_region_destroy(&region); // release the copied bitmap
//   thp_handler_destroy(&handler);
//   thp_container_destroy(container);
# endif // THP_HANDLER_H
