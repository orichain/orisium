#ifndef ORITLSF_DIAGNOSTICS_H
#define ORITLSF_DIAGNOSTICS_H

#include "oritlsf/pool.h"

#if defined(DEVELOPMENT)
static inline size_t tlsf_check_leaks_and_report(const char *label, const oritlsf_pool_t *pool) {
    if (!pool || !pool->pool_start || pool->pool_start >= pool->pool_end) {
        return 0;
    }

    fprintf(stderr, "\n%s=== TLSF POOL REPORT ===\n", label);
    fprintf(stderr, "%sPool %p - %p (size=%zu)\n", label, (void*)pool->pool_start, (void*)pool->pool_end, (size_t)(pool->pool_end - pool->pool_start));

    size_t total_leaked = 0;
    size_t leaked_count = 0;
    uint8_t *cur = pool->pool_start;
    block_header_t *prev = NULL;

    while (cur + (ptrdiff_t)OVERHEAD <= pool->pool_end) {
        block_header_t *bh = (block_header_t*)cur;
        if (!in_pool(pool, bh) || !header_aligned(bh) || bh->size == 0 || cur + (ptrdiff_t)bh->size > pool->pool_end) {
            fprintf(stderr, "%sCORRUPTION at %p: invalid metadata (size=%zu). Abort scan.\n", label, (void*)bh, bh->size);
            break;
        }

        if (prev && bh->prev_phys_block != prev) {
            fprintf(stderr, "%sBROKEN prev_phys chain: block %p expects %p but has %p\n", label, (void*)bh, (void*)prev, (void*)bh->prev_phys_block);
        }

        bool is_sentinel = (cur == pool->pool_end - OVERHEAD) && (bh->size == OVERHEAD) && (bh->status == 1);

        if (!is_sentinel) {
            uint8_t *footer_ptr = (uint8_t*)bh + bh->size - FOOTER_SIZE;
            if (in_pool(pool, footer_ptr) && footer_ptr + FOOTER_SIZE <= pool->pool_end) {
                uint64_t f = *(uint64_t*)footer_ptr;
                if (f != GUARD_MAGIC) {
                    fprintf(stderr, "%sFOOTER CORRUPTED at %p (got %llu)\n", label, (void*)bh, (unsigned long long)f);
                }
            }
        }

        if (bh->status == 1) {
            size_t payload = (bh->size > OVERHEAD + FOOTER_SIZE) ? (bh->size - OVERHEAD - FOOTER_SIZE) : 0;

            if (is_sentinel) {
                fprintf(stderr, "%sSENTINEL: block=%p size=%zu (ignored)\n", label, (void*)bh, bh->size);
            } else {
                fprintf(stderr, "%sALLOC: block=%p size=%zu payload=%zu -> payload_ptr=%p debugging=%s\n", label, (void*)bh, bh->size, payload, (void*)((uint8_t*)bh + OVERHEAD), (char *)bh->debugging);
                total_leaked += bh->size;
                leaked_count++;
            }
        }

        prev = bh;
        cur += bh->size;
        if (cur > pool->pool_end) {
            fprintf(stderr, "%sCORRUPTION: Block size leads past pool end. Abort scan.\n", label);
            break;
        }
    }

    if (leaked_count) {
        fprintf(stderr, "%sTOTAL LEAKED: %zu blocks, %zu bytes\n", label, leaked_count, total_leaked);
    } else {
        fprintf(stderr, "%sNo allocations outstanding.\n", label);
    }
    fprintf(stderr, "%s=== END TLSF REPORT ===\n", label);
    return total_leaked;
}
#endif

static inline void *oritlsf_cleanup_pool(const char *label, oritlsf_pool_t *pool) {
    if (!pool) {
        return NULL;
    }
#if defined(DEVELOPMENT)
    if (pool->pool_start) tlsf_check_leaks_and_report(label, pool);
#endif
    void *start = pool->pool_start;
    memset(pool, 0, sizeof(*pool));
    return start;
}

#endif
