#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
    #define _POSIX_C_SOURCE 200809L
#endif

#include "tbuck.h"

#include <stdlib.h>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
    #define TBUCK_SAFE_SLEEP_NS 16000000ULL
#else
    #include <time.h>
    #define TBUCK_SAFE_SLEEP_NS 2000000ULL
#endif

struct maui_tbuck
{
    uint64_t rate_pps;
    uint64_t burst_cap;
    uint64_t tokens;
    uint64_t last_ns;
    uint64_t rem_ns;
#ifdef _WIN32
    uint64_t freq;
#endif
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

static inline uint64_t mono_now_ns(const maui_tbuck_t *tb)
{
#ifdef _WIN32
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    uint64_t ticks = (uint64_t)li.QuadPart;
    uint64_t secs  = ticks / tb->freq;
    uint64_t rem   = ticks % tb->freq;
    return (secs * 1000000000ULL) + ((rem * 1000000000ULL) / tb->freq);
#else
    (void)tb;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
#endif
}

static inline void os_sleep_ns(uint64_t ns)
{
#ifdef _WIN32
    DWORD ms = (DWORD)(ns / 1000000ULL);
    if (ms > 0)
    {
        Sleep(ms);
    }
#else
    struct timespec req;
    req.tv_sec  = (time_t)(ns / 1000000000ULL);
    req.tv_nsec = (long)(ns % 1000000000ULL);
    nanosleep(&req, NULL);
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

#ifdef _WIN32
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    tb->freq = (freq.QuadPart > 0) ? (uint64_t)freq.QuadPart : 10000000ULL;
#endif

    tb->rate_pps  = rate_pps;
    tb->burst_cap = (burst_cap > 0) ? burst_cap : (rate_pps > 0 ? rate_pps : 1);
    tb->tokens    = tb->burst_cap;
    tb->last_ns   = mono_now_ns(tb);
    tb->rem_ns    = 0;

    return tb;
}

void maui_tbuck_destroy(maui_tbuck_t *tb)
{
    free(tb);
}

void maui_tbuck_consume_blocking(maui_tbuck_t *tb, uint64_t tokens)
{
    if (!tb || tokens == 0 || tb->rate_pps == 0)
    {
        return;
    }

    if (tokens > tb->burst_cap)
    {
        tokens = tb->burst_cap;
    }

    uint64_t now = mono_now_ns(tb);
    tbuck_refill(tb, now);

    if (tb->tokens >= tokens)
    {
        tb->tokens -= tokens;
        return;
    }

    uint64_t wait_ns   = deficit_to_ns(tb, tokens - tb->tokens);
    uint64_t target_ns = now + wait_ns;

    while (now < target_ns)
    {
        uint64_t rem = target_ns - now;
        if (rem <= TBUCK_SAFE_SLEEP_NS)
        {
            break;
        }
        os_sleep_ns(rem - TBUCK_SAFE_SLEEP_NS);
        now = mono_now_ns(tb);
    }

    while ((now = mono_now_ns(tb)) < target_ns)
    {
        cpu_relax();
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
}
