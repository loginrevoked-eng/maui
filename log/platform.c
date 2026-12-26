#include "platform.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/time.h>
#endif

void log_platform_lock_init(log_platform_lock_t *lock)
{
    if (!lock) return;
#ifdef _WIN32
    InitializeSRWLock(lock);
#else
    pthread_mutex_init(lock, NULL);
#endif
}

void log_platform_lock(log_platform_lock_t *lock)
{
    if (!lock) return;
#ifdef _WIN32
    AcquireSRWLockExclusive(lock);
#else
    pthread_mutex_lock(lock);
#endif
}

void log_platform_unlock(log_platform_lock_t *lock)
{
    if (!lock) return;
#ifdef _WIN32
    ReleaseSRWLockExclusive(lock);
#else
    pthread_mutex_unlock(lock);
#endif
}

void log_platform_lock_destroy(log_platform_lock_t *lock)
{
    if (!lock) return;
#ifndef _WIN32
    pthread_mutex_destroy(lock);
#else
    (void)lock;
#endif
}

uint64_t log_platform_time_ms(void)
{
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart  = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return (uint64_t)((uli.QuadPart - 116444736000000000ULL) / 10000ULL);
#else
    struct timeval tv;
    if (gettimeofday(&tv, NULL) == 0)
    {
        return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
    }
    return (uint64_t)time(NULL) * 1000ULL;
#endif
}

void log_platform_format_timestamp(uint64_t timestamp_ms, char *buf, size_t cap)
{
    if (!buf || cap == 0) return;

    time_t sec      = (time_t)(timestamp_ms / 1000ULL);
    unsigned int ms = (unsigned int)(timestamp_ms % 1000ULL);
    struct tm tm_val;

#ifdef _WIN32
    if (localtime_s(&tm_val, &sec) != 0)
#else
    if (!localtime_r(&sec, &tm_val))
#endif
    {
        snprintf(buf, cap, "%" PRIu64, timestamp_ms);
        return;
    }

    char date_buf[24];
    strftime(date_buf, sizeof(date_buf), "%Y-%m-%d %H:%M:%S", &tm_val);
    snprintf(buf, cap, "%s.%03u", date_buf, ms);
}

void log_platform_console_init(bool use_colors)
{
#ifdef _WIN32
    if (!use_colors) return;
    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h_out != INVALID_HANDLE_VALUE)
    {
        DWORD mode = 0;
        if (GetConsoleMode(h_out, &mode))
        {
            SetConsoleMode(h_out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
    HANDLE h_err = GetStdHandle(STD_ERROR_HANDLE);
    if (h_err != INVALID_HANDLE_VALUE)
    {
        DWORD mode = 0;
        if (GetConsoleMode(h_err, &mode))
        {
            SetConsoleMode(h_err, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
#else
    (void)use_colors;
#endif
}

static bool make_dir_single(const char *dir)
{
#ifdef _WIN32
    if (_mkdir(dir) == 0 || errno == EEXIST) return true;
#else
    if (mkdir(dir, 0755) == 0 || errno == EEXIST) return true;
#endif
    return false;
}

bool log_platform_create_parent_dirs(const char *filepath)
{
    if (!filepath || filepath[0] == '\0') return false;

    size_t len = strlen(filepath);
    char *copy = (char *)malloc(len + 1);
    if (!copy) return false;
    memcpy(copy, filepath, len + 1);

    for (size_t i = 1; i < len; i++)
    {
        if (copy[i] == '/' || copy[i] == '\\')
        {
            if (i == 2 && copy[1] == ':') continue;
            char saved = copy[i];
            copy[i] = '\0';
            if (!make_dir_single(copy))
            {
                free(copy);
                return false;
            }
            copy[i] = saved;
        }
    }

    free(copy);
    return true;
}
