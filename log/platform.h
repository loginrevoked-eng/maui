#ifndef LOG_PLATFORM_H
#define LOG_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
typedef SRWLOCK log_platform_lock_t;
#else
#include <pthread.h>
typedef pthread_mutex_t log_platform_lock_t;
#endif

void     log_platform_lock_init(log_platform_lock_t *lock);
void     log_platform_lock(log_platform_lock_t *lock);
void     log_platform_unlock(log_platform_lock_t *lock);
void     log_platform_lock_destroy(log_platform_lock_t *lock);

uint64_t log_platform_time_ms(void);
void     log_platform_format_timestamp(uint64_t timestamp_ms, char *buf, size_t cap);
void     log_platform_console_init(bool use_colors);
bool     log_platform_create_parent_dirs(const char *filepath);

#endif
