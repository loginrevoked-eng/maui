#include "route/platform.h"
#include "pool/pool.h"
#include "pool/deser.h"
#include "pool/shard.h"
#include "log/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>

int main(void)
{
    log_console_sink_ctx_t console_ctx = {0};
    log_sink_t console_sink = log_console_sink(&console_ctx, LOG_LEVEL_DEBUG, true);

    log_file_sink_ctx_t file_ctx = {0};
    log_sink_t file_sink = log_file_sink(&file_ctx, LOG_LEVEL_TRACE, "logs/maui.log", true);

    logger_init();
    logger_add_sink(&console_sink);
    logger_add_sink(&file_sink);

    maui_route_t route = {0};
    if (!maui_load_eth_route(&route))
    {
        LOG_ERROR("Failed to load default Ethernet route");
        logger_destroy();
        return 1;
    }

    maui_route_ntoh(&route, &route);

    LOG_INFO("Loaded default Ethernet route:\n" MAUI_ROUTE_FMT, MAUI_ROUTE_ARG(route));

    maui_pool_t pool = {0};

    if (!maui_pool_init(&pool, "10.0.0.0/24", "22,80,443,8000-8002"))
    {
        LOG_ERROR("Failed to initialize pool");
        logger_destroy();
        return 1;
    }

    char self_cidr[32];
    snprintf(self_cidr, sizeof(self_cidr), MAUI_IP_FMT "/32", MAUI_IP_ARG(route.self.ipv4));

    if (!maui_pool_exclude(&pool, "10.0.0.0/28") ||
        !maui_pool_exclude(&pool, "10.0.0.255") ||
        !maui_pool_exclude(&pool, self_cidr))
    {
        LOG_ERROR("Failed to add exclusions");
        maui_pool_clear(&pool);
        logger_destroy();
        return 1;
    }

    LOG_INFO("Includes local IP " MAUI_IP_FMT "/32: %s",
             MAUI_IP_ARG(route.self.ipv4),
             maui_pool_includes(&pool, route.self.ipv4, 32) ? "yes" : "no");

    maui_shard_list_t shards = {0};
    uint32_t shard_count = maui_pool_into_shards(&pool, 4, &shards);
    if (shard_count == 0)
    {
        LOG_ERROR("Failed to split pool into shards");
        maui_pool_clear(&pool);
        logger_destroy();
        return 1;
    }

    uint64_t total_restored = 0;

    for (uint32_t i = 0; i < shard_count; i++)
    {
        maui_pool_t worker = {0};
        if (!maui_pool_parse(&worker, shards.items[i].data, shards.items[i].len))
        {
            LOG_ERROR("Failed to parse shard %u", i);
            maui_pool_shards_clear(&shards);
            maui_pool_clear(&pool);
            logger_destroy();
            return 1;
        }

        uint32_t ip   = 0;
        uint16_t port = 0;
        uint64_t seen = 0;

        while (maui_pool_next(&worker, &ip, &port))
        {
            if (seen < 3)
            {
                LOG_INFO("Shard %u sample: " MAUI_IP_FMT ":%u", i, MAUI_IP_ARG(ip), (unsigned int)port);
            }
            seen++;
        }

        total_restored += seen;
        maui_pool_clear(&worker);
    }

    LOG_INFO("Verified %" PRIu64 "/%" PRIu64 " targets across %u shards",
             total_restored, pool.total_targets, shard_count);

    maui_pool_shards_clear(&shards);
    maui_pool_clear(&pool);
    logger_destroy();
    return 0;
}
