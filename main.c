#include "route/platform.h"
#include "pool/pool.h"
#include "pool/deser.h"
#include "pool/shard.h"
#include "log/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>

static inline uint32_t maui_bswap32(uint32_t x)
{
    return ((x & 0x000000FFU) << 24) |
           ((x & 0x0000FF00U) << 8)  |
           ((x & 0x00FF0000U) >> 8)  |
           ((x & 0xFF000000U) >> 24);
}

int main(void)
{
    log_console_sink_ctx_t console_ctx = {0};
    log_sink_t console_sink = log_console_sink(&console_ctx, true);

    logger_init(LOG_LEVEL_TRACE);
    logger_add_sink(&console_sink, LOG_LEVEL_DEBUG);

    maui_route_t route = {0};
    if (!maui_load_eth_route(&route))
    {
        LOG_ERROR("Failed to load default Ethernet route");
        logger_destroy();
        return 1;
    }

    uint32_t self_ip = maui_bswap32(route.self.ipv4);
    uint32_t gw_ip   = maui_bswap32(route.gateway.ipv4);

    LOG_INFO("Interface: %s | Self: " MAUI_IP_FMT " (%02x:%02x:%02x:%02x:%02x:%02x) | Gateway: " MAUI_IP_FMT " (%02x:%02x:%02x:%02x:%02x:%02x)",
             route.iface,
             MAUI_IP_ARG(self_ip),
             route.self.mac[0], route.self.mac[1], route.self.mac[2],
             route.self.mac[3], route.self.mac[4], route.self.mac[5],
             MAUI_IP_ARG(gw_ip),
             route.gateway.mac[0], route.gateway.mac[1], route.gateway.mac[2],
             route.gateway.mac[3], route.gateway.mac[4], route.gateway.mac[5]);

    maui_pool_t pool = {0};

    if (!maui_pool_init(&pool, "10.0.0.0/24", "22,80,443,8000-8002"))
    {
        LOG_ERROR("Failed to initialize pool");
        logger_destroy();
        return 1;
    }

    char self_cidr[32];
    snprintf(self_cidr, sizeof(self_cidr), MAUI_IP_FMT "/32", MAUI_IP_ARG(self_ip));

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
             MAUI_IP_ARG(self_ip),
             maui_pool_includes(&pool, self_ip, 32) ? "yes" : "no");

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
