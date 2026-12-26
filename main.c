#include "cfg.h"
#include "mux.h"
#include "stats.h"
#include "route/platform.h"
#include "pool/pool.h"
#include "pool/deser.h"
#include "pool/shard.h"
#include "log/log.h"
#include "tests/test.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#ifdef _WIN32
    #define WIN32_LEAN_AND_MEAN
    #include <windows.h>
#else
    #include <signal.h>
    #include <unistd.h>
#endif

static atomic_bool s_stop = false;

static void sleep_ms(uint32_t ms)
{
#ifdef _WIN32
    Sleep(ms);
#else
    struct timespec ts = {
        .tv_sec  = ms / 1000U,
        .tv_nsec = (long)(ms % 1000U) * 1000000L,
    };
    nanosleep(&ts, NULL);
#endif
}

#ifdef _WIN32
static BOOL WINAPI win_ctrl_handler(DWORD ctrl_type)
{
    switch (ctrl_type)
    {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
        case CTRL_LOGOFF_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            atomic_store_explicit(&s_stop, true, memory_order_release);
            return TRUE;
        default:
            return FALSE;
    }
}

static bool set_ctrl_handler(void)
{
    if (!SetConsoleCtrlHandler(win_ctrl_handler, TRUE))
    {
        LOG_ERROR("Failed to register Windows console control handler (%lu)", GetLastError());
        return false;
    }
    return true;
}
#else
static void posix_sig_handler(int sig)
{
    (void)sig;
    atomic_store_explicit(&s_stop, true, memory_order_release);
}

static bool set_ctrl_handler(void)
{
    struct sigaction sa = {0};
    sa.sa_handler = posix_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGINT, &sa, NULL) != 0)
    {
        LOG_ERROR("Failed to register SIGINT handler");
        return false;
    }

    if (sigaction(SIGTERM, &sa, NULL) != 0)
    {
        LOG_ERROR("Failed to register SIGTERM handler");
        return false;
    }

    return true;
}
#endif

static void setup_logger(const maui_cfg_t *cfg)
{
    static log_console_sink_ctx_t console_ctx = {0};
    static log_file_sink_ctx_t file_ctx = {0};

    log_sink_t console_sink = log_console_sink(&console_ctx, cfg->log_level, true);
    log_sink_t file_sink = log_file_sink(&file_ctx, LOG_LEVEL_TRACE, "logs/{ts}.log", true);

    logger_init();
    logger_add_sink(&console_sink);
    logger_add_sink(&file_sink);
}

static bool load_shard_file(const char *path, maui_pool_t *out_pool)
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
    {
        LOG_ERROR("Failed to open shard file '%s'", path);
        return false;
    }

    if (fseek(fp, 0, SEEK_END) != 0)
    {
        fclose(fp);
        return false;
    }

    long size = ftell(fp);
    if (size <= 0)
    {
        fclose(fp);
        return false;
    }
    rewind(fp);

    uint8_t *buf = malloc((size_t)size);
    if (!buf)
    {
        fclose(fp);
        return false;
    }

    size_t nread = fread(buf, 1, (size_t)size, fp);
    fclose(fp);

    if (nread != (size_t)size)
    {
        free(buf);
        return false;
    }

    bool ok = maui_pool_parse(out_pool, buf, (size_t)size);
    free(buf);
    return ok;
}

static bool init_pool_from_target(maui_pool_t *pool, const maui_cfg_t *cfg)
{
    if (!maui_pool_init(pool, cfg->target, cfg->ports))
    {
        LOG_ERROR("Failed to initialize pool");
        return false;
    }

    if (cfg->exclude_reserved && !maui_pool_exclude_reserved(pool))
    {
        LOG_ERROR("Failed to exclude reserved RFC ranges");
        return false;
    }

    for (size_t i = 0; i < cfg->exclude_count; i++)
    {
        if (!maui_pool_exclude(pool, cfg->excludes[i]))
        {
            LOG_ERROR("Failed to exclude '%s'", cfg->excludes[i]);
            return false;
        }
    }

    return true;
}

static int dump_shards(const maui_cfg_t *cfg)
{
    maui_pool_t pool = {0};
    if (!init_pool_from_target(&pool, cfg))
    {
        maui_pool_clear(&pool);
        return 1;
    }

    maui_shard_list_t shards = {0};
    if (maui_pool_into_shards(&pool, cfg->shards, &shards) == 0)
    {
        LOG_ERROR("Failed to dump shards");
        maui_pool_clear(&pool);
        return 1;
    }

    for (size_t i = 0; i < shards.count; i++)
    {
        char path[64];
        snprintf(path, sizeof(path), "shard_%zu.maui", i);

        FILE *fp = fopen(path, "wb");
        if (!fp)
        {
            LOG_ERROR("Failed to open shard output '%s'", path);
            maui_pool_shards_clear(&shards);
            maui_pool_clear(&pool);
            return 1;
        }

        bool wrote_all = fwrite(shards.items[i].data, 1, shards.items[i].len, fp) == shards.items[i].len;
        bool closed = fclose(fp) == 0;
        if (!wrote_all || !closed)
        {
            LOG_ERROR("Failed to write shard output '%s'", path);
            remove(path);
            maui_pool_shards_clear(&shards);
            maui_pool_clear(&pool);
            return 1;
        }

        LOG_INFO("Wrote shard %zu/%zu to '%s' (%" PRIu32 " bytes)",
                 i + 1, shards.count, path, shards.items[i].len);
    }

    maui_pool_shards_clear(&shards);
    maui_pool_clear(&pool);
    return 0;
}

static void on_packet_sent(uint32_t addr, uint16_t port, void *ud)
{
    (void)ud;
    LOG_TRACE("Sent probe to " MAUI_IP_FMT ":%u", MAUI_IP_ARG(addr), (unsigned int)port);
}

static void on_packet_recv(uint32_t addr, uint16_t port, bool open, void *ud)
{
    (void)ud;
    if (open)
    {
        LOG_INFO("OPEN " MAUI_IP_FMT ":%u", MAUI_IP_ARG(addr), (unsigned int)port);
    }
}

static int maui_start_scan(const maui_cfg_t *cfg)
{
    maui_route_t route = {0};
    if (!maui_load_eth_route(&route))
    {
        LOG_ERROR("Failed to load default Ethernet route");
        return 1;
    }

    maui_route_t host_route = route;
    maui_route_ntoh(&route, &host_route);
    LOG_INFO("Loaded default Ethernet route:\n" MAUI_ROUTE_FMT, MAUI_ROUTE_ARG_N(route));

    maui_pool_t pool = {0};
    if (cfg->target)
    {
        if (!init_pool_from_target(&pool, cfg))
        {
            maui_pool_clear(&pool);
            return 1;
        }
    }
    else
    {
        if (!load_shard_file(cfg->shard, &pool))
        {
            LOG_ERROR("Failed to load shard file '%s'", cfg->shard);
            maui_pool_clear(&pool);
            return 1;
        }
    }

    LOG_INFO("Includes local IP " MAUI_IP_FMT "/32: %s",
             MAUI_IP_ARG(host_route.self.ipv4),
             maui_pool_includes(&pool, host_route.self.ipv4, UINT32_MAX) ? "yes" : "no");

    if (cfg->dry_run)
    {
        LOG_INFO("Dry run enabled (%" PRIu64 " total targets); exiting before scan",
                 pool.total_targets);
        maui_pool_clear(&pool);
        return 0;
    }

    atomic_store_explicit(&s_stop, false, memory_order_release);

    maui_mux_t mux = {
        .route      = host_route,
        .pcap_batch = cfg->pcap_batch,
        .rate_pps   = cfg->rate_pps,
        .sport      = cfg->sport,
        .pool       = &pool,
        .on_sent    = on_packet_sent,
        .on_sent_ud = NULL,
        .on_recv    = on_packet_recv,
        .on_recv_ud = NULL,
    };

    if (maui_mux_start(&mux, &s_stop) != 0)
    {
        LOG_ERROR("Failed to start mux");
        maui_pool_clear(&pool);
        return 1;
    }

    while (!atomic_load_explicit(&s_stop, memory_order_acquire))
    {
        maui_tx_state_t tx_state = (maui_tx_state_t)atomic_load_explicit(&mux.tx.state, memory_order_acquire);
        if (tx_state == MAUI_TX_STATE_ADDRESS_POOL_EXHAUSTED ||
            tx_state == MAUI_TX_STATE_INTERRUPTED ||
            tx_state == MAUI_TX_STATE_ERROR)
        {
            break;
        }
        sleep_ms(20);
    }

    if (atomic_load_explicit(&s_stop, memory_order_acquire))
    {
        LOG_INFO("Stop signal received, shutting down scan...");
        maui_mux_stop(&mux);
    }

    int tx_rc = maui_mux_wait_tx(&mux);
    maui_mux_stop(&mux);
    int rx_rc = maui_mux_wait_rx(&mux);

    LOG_INFO("\n" MAUI_STATS_FMT, MAUI_STATS_ARG(&mux.stats));

    maui_mux_close(&mux);
    maui_pool_clear(&pool);
    return (tx_rc == 0 && rx_rc == 0) ? 0 : 1;
}

int main(int argc, char **argv)
{
    maui_cfg_t cfg = {0};
    maui_cfg_parse(&cfg, argc, argv);

    setup_logger(&cfg);

    if (!set_ctrl_handler())
    {
        maui_cfg_free(&cfg);
        logger_destroy();
        return 1;
    }

    int rc = 1;
    switch (cfg.cmd)
    {
        case MAUI_CMD_DUMP:
            rc = dump_shards(&cfg);
            break;

        case MAUI_CMD_TEST:
            rc = Test_Main();
            break;

        case MAUI_CMD_SCAN:
            rc = maui_start_scan(&cfg);
            break;
    }

    maui_cfg_free(&cfg);
    logger_destroy();
    return rc;
}
