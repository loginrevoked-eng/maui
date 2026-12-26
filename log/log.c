#include "log.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static struct {
    log_sink_t          sinks[LOGGER_MAX_SINKS];
    size_t              sink_count;
    log_platform_lock_t lock;
    bool                initialized;
} g_logger;

static const char *const LEVEL_NAMES[]  = { "TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL" };
static const char *const LEVEL_COLORS[] = { "\x1b[90m", "\x1b[36m", "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[35m" };

static const char *basename_path(const char *path)
{
    if (!path) return "";
    const char *slash  = strrchr(path, '\\');
    const char *fslash = strrchr(path, '/');
    if (fslash && (!slash || fslash > slash)) slash = fslash;
    return slash ? slash + 1 : path;
}

static void format_filename_ts(char *buf, size_t buf_size)
{
    time_t now = time(NULL);
    struct tm tm_now;
#if defined(_WIN32)
    localtime_s(&tm_now, &now);
#else
    localtime_r(&now, &tm_now);
#endif
    snprintf(buf, buf_size, "%02d-%02d-%02d-%02d-%02d-%02d",
             tm_now.tm_year % 100,
             tm_now.tm_mon + 1,
             tm_now.tm_mday,
             tm_now.tm_hour,
             tm_now.tm_min,
             tm_now.tm_sec);
}

static char *expand_path_ts(const char *path)
{
    if (!path) return NULL;

    const char *token = "{ts}";
    const size_t token_len = 4;

    char ts[32];
    format_filename_ts(ts, sizeof(ts));
    size_t ts_len = strlen(ts);

    size_t count = 0;
    const char *p = path;
    while ((p = strstr(p, token)) != NULL) {
        count++;
        p += token_len;
    }

    size_t path_len = strlen(path);
    size_t out_len = path_len + count * (ts_len - token_len);
    char *out = (char *)malloc(out_len + 1);
    if (!out) return NULL;

    const char *src = path;
    char *dst = out;
    while ((p = strstr(src, token)) != NULL) {
        size_t chunk = (size_t)(p - src);
        memcpy(dst, src, chunk);
        dst += chunk;
        memcpy(dst, ts, ts_len);
        dst += ts_len;
        src = p + token_len;
    }
    strcpy(dst, src);
    return out;
}

void logger_init(void)
{
    if (g_logger.initialized) {
        logger_destroy();
    }
    memset(&g_logger, 0, sizeof(g_logger));
    log_platform_lock_init(&g_logger.lock);
    g_logger.initialized = true;
}

void logger_destroy(void)
{
    if (!g_logger.initialized) return;
    log_platform_lock(&g_logger.lock);
    for (size_t i = 0; i < g_logger.sink_count; ++i) {
        if (g_logger.sinks[i].on_flush) g_logger.sinks[i].on_flush(g_logger.sinks[i].userdata);
        if (g_logger.sinks[i].on_close) g_logger.sinks[i].on_close(g_logger.sinks[i].userdata);
    }
    g_logger.sink_count = 0;
    log_platform_unlock(&g_logger.lock);
    log_platform_lock_destroy(&g_logger.lock);
    g_logger.initialized = false;
}

bool logger_add_sink(const log_sink_t *sink)
{
    if (!sink) return false;
    if (!g_logger.initialized) logger_init();

    log_platform_lock(&g_logger.lock);
    if (g_logger.sink_count >= LOGGER_MAX_SINKS) {
        log_platform_unlock(&g_logger.lock);
        return false;
    }

    if (sink->on_init && !sink->on_init(sink->userdata)) {
        if (sink->on_close) sink->on_close(sink->userdata);
        log_platform_unlock(&g_logger.lock);
        return false;
    }

    g_logger.sinks[g_logger.sink_count++] = *sink;
    log_platform_unlock(&g_logger.lock);
    return true;
}

void logger_log(log_level_t level, const char *file, int line, const char *func, const char *fmt, ...)
{
    if (!g_logger.initialized || !fmt) return;

    log_platform_lock(&g_logger.lock);
    if (level > LOG_LEVEL_RAW || g_logger.sink_count == 0) {
        log_platform_unlock(&g_logger.lock);
        return;
    }

    char buffer[2048];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    log_record_t record = {
        .level        = level,
        .timestamp_ms = log_platform_time_ms(),
        .file         = file,
        .line         = line,
        .func         = func,
        .message      = buffer,
        .label        = NULL,
        .raw          = (level == LOG_LEVEL_RAW)
    };

    for (size_t i = 0; i < g_logger.sink_count; ++i) {
        const log_sink_t *sink = &g_logger.sinks[i];
        if (level < sink->level) continue;
        if (sink->on_log) sink->on_log(level, &record, sink->userdata);
    }

    log_platform_unlock(&g_logger.lock);
}

void logger_flush(void)
{
    if (!g_logger.initialized) return;
    log_platform_lock(&g_logger.lock);
    for (size_t i = 0; i < g_logger.sink_count; ++i) {
        if (g_logger.sinks[i].on_flush) g_logger.sinks[i].on_flush(g_logger.sinks[i].userdata);
    }
    log_platform_unlock(&g_logger.lock);
}

static bool console_sink_init(void *userdata)
{
    log_console_sink_ctx_t *ctx = (log_console_sink_ctx_t *)userdata;
    if (!ctx) return false;
    log_platform_lock_init(&ctx->lock);
    log_platform_console_init(ctx->use_colors);
    return true;
}

static void console_sink_log(log_level_t level, const log_record_t *record, void *userdata)
{
    log_console_sink_ctx_t *ctx = (log_console_sink_ctx_t *)userdata;
    if (!ctx || !record) return;

    log_platform_lock(&ctx->lock);
    if (level == LOG_LEVEL_RAW || record->raw) {
        fputs(record->message, stdout);
        log_platform_unlock(&ctx->lock);
        return;
    }

    if (level > LOG_LEVEL_FATAL) {
        log_platform_unlock(&ctx->lock);
        return;
    }

    char ts[32];
    log_platform_format_timestamp(record->timestamp_ms, ts, sizeof(ts));
    FILE *out        = level >= LOG_LEVEL_ERROR ? stderr : stdout;
    const char *file = basename_path(record->file);
    const char *name = record->label ? record->label : LEVEL_NAMES[level];

    if (ctx->use_colors)
        fprintf(out, "%s %s%-5s\x1b[0m %s:%d: %s\n", ts, LEVEL_COLORS[level], name, file, record->line, record->message);
    else
        fprintf(out, "%s %-5s %s:%d: %s\n", ts, name, file, record->line, record->message);

    log_platform_unlock(&ctx->lock);
}

static void console_sink_flush(void *userdata)
{
    log_console_sink_ctx_t *ctx = (log_console_sink_ctx_t *)userdata;
    if (!ctx) return;
    log_platform_lock(&ctx->lock);
    fflush(stdout);
    fflush(stderr);
    log_platform_unlock(&ctx->lock);
}

static void console_sink_close(void *userdata)
{
    log_console_sink_ctx_t *ctx = (log_console_sink_ctx_t *)userdata;
    if (ctx) log_platform_lock_destroy(&ctx->lock);
}

log_sink_t log_console_sink(log_console_sink_ctx_t *ctx, log_level_t level, bool use_colors)
{
    if (ctx) {
        memset(ctx, 0, sizeof(*ctx));
        ctx->use_colors = use_colors;
    }
    return (log_sink_t){
        .level    = level,
        .userdata = ctx,
        .on_init  = console_sink_init,
        .on_log   = console_sink_log,
        .on_flush = console_sink_flush,
        .on_close = console_sink_close
    };
}

static bool file_sink_init(void *userdata)
{
    log_file_sink_ctx_t *ctx = (log_file_sink_ctx_t *)userdata;
    if (!ctx || !ctx->fp) return false;
    log_platform_lock_init(&ctx->lock);
    return true;
}

static void file_sink_log(log_level_t level, const log_record_t *record, void *userdata)
{
    log_file_sink_ctx_t *ctx = (log_file_sink_ctx_t *)userdata;
    if (!ctx || !record) return;

    log_platform_lock(&ctx->lock);
    if (!ctx->fp) {
        log_platform_unlock(&ctx->lock);
        return;
    }

    if (level == LOG_LEVEL_RAW || record->raw) {
        fputs(record->message, ctx->fp);
    } else {
        char ts[32];
        log_platform_format_timestamp(record->timestamp_ms, ts, sizeof(ts));
        const char *name = record->label ? record->label : (level <= LOG_LEVEL_FATAL ? LEVEL_NAMES[level] : "INFO");
        fprintf(ctx->fp, "%s %-5s %s:%d (%s): %s\n", ts, name, basename_path(record->file), record->line, record->func ? record->func : "", record->message);
    }

    log_platform_unlock(&ctx->lock);
}

static void file_sink_flush(void *userdata)
{
    log_file_sink_ctx_t *ctx = (log_file_sink_ctx_t *)userdata;
    if (!ctx) return;
    log_platform_lock(&ctx->lock);
    if (ctx->fp) fflush(ctx->fp);
    log_platform_unlock(&ctx->lock);
}

static void file_sink_close(void *userdata)
{
    log_file_sink_ctx_t *ctx = (log_file_sink_ctx_t *)userdata;
    if (!ctx) return;
    log_platform_lock(&ctx->lock);
    if (ctx->fp) {
        fclose(ctx->fp);
        ctx->fp = NULL;
    }
    log_platform_unlock(&ctx->lock);
    log_platform_lock_destroy(&ctx->lock);
}

static void stream_sink_close(void *userdata)
{
    log_file_sink_ctx_t *ctx = (log_file_sink_ctx_t *)userdata;
    if (ctx) log_platform_lock_destroy(&ctx->lock);
}

log_sink_t log_file_sink(log_file_sink_ctx_t *ctx, log_level_t level, const char *path, bool append)
{
    if (ctx) {
        memset(ctx, 0, sizeof(*ctx));
        char *resolved_path = expand_path_ts(path);
        if (resolved_path) {
            if (log_platform_create_parent_dirs(resolved_path)) {
                ctx->fp = fopen(resolved_path, append ? "a" : "w");
            }
            free(resolved_path);
        }
    }
    return (log_sink_t){
        .level    = level,
        .userdata = ctx,
        .on_init  = file_sink_init,
        .on_log   = file_sink_log,
        .on_flush = file_sink_flush,
        .on_close = file_sink_close
    };
}

log_sink_t log_stream_sink(log_file_sink_ctx_t *ctx, log_level_t level, FILE *stream)
{
    if (ctx) {
        memset(ctx, 0, sizeof(*ctx));
        ctx->fp = stream;
    }
    return (log_sink_t){
        .level    = level,
        .userdata = ctx,
        .on_init  = file_sink_init,
        .on_log   = file_sink_log,
        .on_flush = file_sink_flush,
        .on_close = stream_sink_close
    };
}
