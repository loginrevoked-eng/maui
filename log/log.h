#ifndef LOG_H
#define LOG_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "platform.h"

#define LOGGER_MAX_SINKS 10

typedef enum
{
    LOG_LEVEL_TRACE = 0,
    LOG_LEVEL_DEBUG,
    LOG_LEVEL_INFO,
    LOG_LEVEL_WARN,
    LOG_LEVEL_ERROR,
    LOG_LEVEL_FATAL,
    LOG_LEVEL_RAW
} log_level_t;

typedef struct
{
    log_level_t level;
    uint64_t    timestamp_ms;
    const char *file;
    int         line;
    const char *func;
    const char *message;
    const char *label;
    bool        raw;
} log_record_t;

typedef struct
{
    log_level_t level;
    void *userdata;
    bool (*on_init)(void *userdata);
    void (*on_log)(log_level_t level, const log_record_t *record, void *userdata);
    void (*on_flush)(void *userdata);
    void (*on_close)(void *userdata);
} log_sink_t;

typedef struct
{
    bool                use_colors;
    log_platform_lock_t lock;
} log_console_sink_ctx_t;

typedef struct
{
    FILE               *fp;
    log_platform_lock_t lock;
} log_file_sink_ctx_t;

void logger_init(void);
bool logger_add_sink(const log_sink_t *sink);
void logger_log(log_level_t level, const char *file, int line, const char *func, const char *fmt, ...);
void logger_flush(void);
void logger_destroy(void);

log_sink_t log_console_sink(log_console_sink_ctx_t *ctx, log_level_t level, bool use_colors);
log_sink_t log_file_sink(log_file_sink_ctx_t *ctx, log_level_t level, const char *path, bool append);
log_sink_t log_stream_sink(log_file_sink_ctx_t *ctx, log_level_t level, FILE *stream);

#define LOG_TRACE(...) logger_log(LOG_LEVEL_TRACE, __FILE__, __LINE__, __func__, __VA_ARGS__)
#define LOG_DEBUG(...) logger_log(LOG_LEVEL_DEBUG, __FILE__, __LINE__, __func__, __VA_ARGS__)
#define LOG_INFO(...)  logger_log(LOG_LEVEL_INFO,  __FILE__, __LINE__, __func__, __VA_ARGS__)
#define LOG_WARN(...)  logger_log(LOG_LEVEL_WARN,  __FILE__, __LINE__, __func__, __VA_ARGS__)
#define LOG_ERROR(...) logger_log(LOG_LEVEL_ERROR, __FILE__, __LINE__, __func__, __VA_ARGS__)
#define LOG_FATAL(...) logger_log(LOG_LEVEL_FATAL, __FILE__, __LINE__, __func__, __VA_ARGS__)
#define LOG_RAW(...)   logger_log(LOG_LEVEL_RAW,   __FILE__, __LINE__, __func__, __VA_ARGS__)

#endif
