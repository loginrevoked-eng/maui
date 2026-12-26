#ifndef MAUI_CFG_H
#define MAUI_CFG_H

#include "log/log.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum
{
    MAUI_CMD_SCAN = 0,
    MAUI_CMD_DUMP,
    MAUI_CMD_TEST
} maui_cmd_t;

typedef struct
{
    maui_cmd_t    cmd;
    const char   *target;
    const char   *shard;
    const char   *ports;
    const char  **excludes;
    size_t        exclude_count;
    log_level_t   log_level;
    uint32_t      shards;
    uint64_t      rate_pps;
    uint64_t      pcap_batch;
    uint16_t      sport;
    bool          dry_run;
    bool          exclude_reserved;
} maui_cfg_t;

void maui_cfg_parse(maui_cfg_t *cfg, int argc, char **argv);
void maui_cfg_free(maui_cfg_t *cfg);

#endif // MAUI_CFG_H
