#include "tbuck.h"
#include "platform.h"

#include <stdlib.h>

#ifdef _WIN32
    #define TBUCK_SAFE_SLEEP_NS 16000000ULL
#else
    #define TBUCK_SAFE_SLEEP_NS 2000000ULL
#endif

struct maui_tbuck
{
    uint64_t       rate_pps;
    uint64_t       burst_cap;
    uint64_t       tokens;
    uint64_t       last_ns;
    uint64_t       rem_ns;
    bool           woken;
    maui_mutex_t   mtx;
    maui_condvar_t cv;
};

static inline void cpu_relax(void)
{
#ifdef _WIN32
    YieldProcessor();
#elif defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ __volatile__("yield" ::: "memory");
#endif
}

static void tbuck_refill(maui_tbuck_t *tb, uint64_t now_ns)
{
    if (tb->rate_pps == 0)
    {
        tb->tokens  = tb->burst_cap;
        tb->last_ns = now_ns;
        return;
    }

    if (now_ns <= tb->last_ns)
    {
        return;
    }

    uint64_t elapsed = now_ns - tb->last_ns;
    tb->last_ns      = now_ns;

    if (tb->tokens >= tb->burst_cap)
    {
        tb->rem_ns = 0;
        return;
    }

    uint64_t whole_secs = elapsed / 1000000000ULL;
    uint64_t sub_ns     = elapsed % 1000000000ULL;

    uint64_t added = whole_secs * tb->rate_pps;
    uint64_t num   = sub_ns * tb->rate_pps + tb->rem_ns;

    added     += num / 1000000000ULL;
    tb->rem_ns = num % 1000000000ULL;

    if (added > 0)
    {
        tb->tokens += added;
        if (tb->tokens >= tb->burst_cap)
        {
            tb->tokens = tb->burst_cap;
            tb->rem_ns = 0;
        }
    }
}

static inline uint64_t deficit_to_ns(const maui_tbuck_t *tb, uint64_t deficit)
{
    uint64_t whole_secs = deficit / tb->rate_pps;
    uint64_t rem_tokens = deficit % tb->rate_pps;

    uint64_t num = rem_tokens * 1000000000ULL;
    if (num > tb->rem_ns)
    {
        num -= tb->rem_ns;
    }
    else
    {
        num = 0;
    }

    return (whole_secs * 1000000000ULL) + ((num + tb->rate_pps - 1) / tb->rate_pps);
}

maui_tbuck_t *maui_tbuck_create(uint64_t rate_pps, uint64_t burst_cap)
{
    maui_tbuck_t *tb = calloc(1, sizeof(*tb));
    if (!tb)
    {
        return NULL;
    }

    if (!maui_mutex_init(&tb->mtx))
    {
        free(tb);
        return NULL;
    }

    if (!maui_condvar_init(&tb->cv))
    {
        maui_mutex_destroy(&tb->mtx);
        free(tb);
        return NULL;
    }

    tb->rate_pps  = rate_pps;
    tb->burst_cap = (burst_cap > 0) ? burst_cap : (rate_pps > 0 ? rate_pps : 1);
    tb->tokens    = tb->burst_cap;
    tb->last_ns   = maui_now_ns();
    tb->rem_ns    = 0;
    tb->woken     = false;

    return tb;
}

void maui_tbuck_destroy(maui_tbuck_t *tb)
{
    if (!tb)
    {
        return;
    }

    maui_condvar_destroy(&tb->cv);
    maui_mutex_destroy(&tb->mtx);
    free(tb);
}

void maui_tbuck_wake(maui_tbuck_t *tb)
{
    if (!tb)
    {
        return;
    }

    maui_mutex_lock(&tb->mtx);
    tb->woken = true;
    maui_condvar_broadcast(&tb->cv);
    maui_mutex_unlock(&tb->mtx);
}

bool maui_tbuck_consume_blocking(maui_tbuck_t *tb, uint64_t tokens)
{
    if (!tb || tokens == 0 || tb->rate_pps == 0)
    {
        return true;
    }

    maui_mutex_lock(&tb->mtx);

    if (tb->woken)
    {
        maui_mutex_unlock(&tb->mtx);
        return false;
    }

    if (tokens > tb->burst_cap)
    {
        tokens = tb->burst_cap;
    }

    uint64_t now = maui_now_ns();
    tbuck_refill(tb, now);

    if (tb->tokens >= tokens)
    {
        tb->tokens -= tokens;
        maui_mutex_unlock(&tb->mtx);
        return true;
    }

    uint64_t wait_ns        = deficit_to_ns(tb, tokens - tb->tokens);
    uint64_t target_ns      = now + wait_ns;
    uint64_t sleep_until_ns = (wait_ns > TBUCK_SAFE_SLEEP_NS)
                                  ? (target_ns - TBUCK_SAFE_SLEEP_NS)
                                  : now;

    while (!tb->woken && now < sleep_until_ns)
    {
        maui_condvar_timedwait(&tb->cv, &tb->mtx, sleep_until_ns - now);
        now = maui_now_ns();
    }

    bool woken = tb->woken;
    maui_mutex_unlock(&tb->mtx);

    if (woken)
    {
        return false;
    }

    while ((now = maui_now_ns()) < target_ns)
    {
        cpu_relax();
    }

    maui_mutex_lock(&tb->mtx);

    if (tb->woken)
    {
        maui_mutex_unlock(&tb->mtx);
        return false;
    }

    tbuck_refill(tb, now);
    if (tb->tokens >= tokens)
    {
        tb->tokens -= tokens;
    }
    else
    {
        tb->tokens = 0;
    }

    maui_mutex_unlock(&tb->mtx);
    return true;
}
