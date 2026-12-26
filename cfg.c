#include "cfg.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static _Noreturn void cfg_panic(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    fprintf(stderr, "maui_cfg panic: ");
    vfprintf(stderr, fmt, args);
    fprintf(stderr, "\n");
    va_end(args);
    exit(EXIT_FAILURE);
}

static bool parse_u64(const char *str, uint64_t *out)
{
    if (!str || *str == '\0' || *str == '-')
    {
        return false;
    }

    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(str, &end, 10);
    if (errno != 0 || end == str || *end != '\0')
    {
        return false;
    }

    *out = (uint64_t)val;
    return true;
}

static bool parse_u32(const char *str, uint32_t *out)
{
    uint64_t val = 0;
    if (!parse_u64(str, &val) || val > UINT32_MAX)
    {
        return false;
    }

    *out = (uint32_t)val;
    return true;
}

static bool parse_u16(const char *str, uint16_t *out)
{
    uint64_t val = 0;
    if (!parse_u64(str, &val) || val == 0 || val > UINT16_MAX)
    {
        return false;
    }

    *out = (uint16_t)val;
    return true;
}

static bool str_eq_icase(const char *a, const char *b)
{
    while (*a && *b)
    {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
        {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool parse_log_level(const char *str, log_level_t *out)
{
    if (!str)
    {
        return false;
    }

    if (str_eq_icase(str, "trace"))
    {
        *out = LOG_LEVEL_TRACE;
    }
    else if (str_eq_icase(str, "debug"))
    {
        *out = LOG_LEVEL_DEBUG;
    }
    else if (str_eq_icase(str, "info"))
    {
        *out = LOG_LEVEL_INFO;
    }
    else if (str_eq_icase(str, "warn") || str_eq_icase(str, "warning"))
    {
        *out = LOG_LEVEL_WARN;
    }
    else if (str_eq_icase(str, "error"))
    {
        *out = LOG_LEVEL_ERROR;
    }
    else if (str_eq_icase(str, "fatal"))
    {
        *out = LOG_LEVEL_FATAL;
    }
    else if (str_eq_icase(str, "raw"))
    {
        *out = LOG_LEVEL_RAW;
    }
    else
    {
        return false;
    }

    return true;
}

static bool is_single_cidr(const char *str)
{
    if (!str || *str == '\0')
    {
        return false;
    }

    if (strchr(str, ',') || strchr(str, '-') || strchr(str, ' '))
    {
        return false;
    }

    const char *slash = strchr(str, '/');
    if (!slash || slash == str || *(slash + 1) == '\0' || strchr(slash + 1, '/'))
    {
        return false;
    }

    uint32_t prefix = 0;
    if (!parse_u32(slash + 1, &prefix) || prefix > 32)
    {
        return false;
    }

    return true;
}

static void push_exclude(maui_cfg_t *cfg, const char *cidr)
{
    const char **next = realloc((void *)cfg->excludes, (cfg->exclude_count + 1) * sizeof(*cfg->excludes));
    if (!next)
    {
        cfg_panic("out of memory while storing --exclude");
    }

    cfg->excludes = next;
    cfg->excludes[cfg->exclude_count++] = cidr;
}

void maui_cfg_free(maui_cfg_t *cfg)
{
    if (!cfg)
    {
        return;
    }

    free((void *)cfg->excludes);
    cfg->excludes = NULL;
    cfg->exclude_count = 0;
}

void maui_cfg_parse(maui_cfg_t *cfg, int argc, char **argv)
{
    if (!cfg)
    {
        cfg_panic("cfg pointer is NULL");
    }

    *cfg = (maui_cfg_t){
        .cmd              = MAUI_CMD_SCAN,
        .target           = NULL,
        .shard            = NULL,
        .ports            = NULL,
        .excludes         = NULL,
        .exclude_count    = 0,
        .log_level        = LOG_LEVEL_TRACE,
        .shards           = 0,
        .rate_pps         = 1000,
        .pcap_batch       = 64,
        .sport            = 40000,
        .dry_run          = false,
        .exclude_reserved = false,
    };

    int start = 1;
    if (argc > 1 && argv[1][0] != '-')
    {
        if (strcmp(argv[1], "dump") == 0)
        {
            cfg->cmd = MAUI_CMD_DUMP;
        }
        else if (strcmp(argv[1], "test") == 0)
        {
            cfg->cmd = MAUI_CMD_TEST;
        }
        else if (strcmp(argv[1], "scan") == 0)
        {
            cfg->cmd = MAUI_CMD_SCAN;
        }
        else
        {
            cfg_panic("unknown subcommand '%s'", argv[1]);
        }
        start = 2;
    }

    for (int i = start; i < argc; i++)
    {
        const char *arg = argv[i];

        if (strcmp(arg, "--dry-run") == 0)
        {
            cfg->dry_run = true;
        }
        else if (strcmp(arg, "--exclude-reserved") == 0)
        {
            cfg->exclude_reserved = true;
        }
        else if (strcmp(arg, "--target") == 0)
        {
            if (++i >= argc)
            {
                cfg_panic("missing value for --target");
            }
            if (!is_single_cidr(argv[i]))
            {
                cfg_panic("invalid --target '%s': must be a single CIDR", argv[i]);
            }
            cfg->target = argv[i];
        }
        else if (strcmp(arg, "--shard") == 0)
        {
            if (++i >= argc)
            {
                cfg_panic("missing value for --shard");
            }
            cfg->shard = argv[i];
        }
        else if (strcmp(arg, "--ports") == 0)
        {
            if (++i >= argc)
            {
                cfg_panic("missing value for --ports");
            }
            cfg->ports = argv[i];
        }
        else if (strcmp(arg, "--exclude") == 0)
        {
            if (++i >= argc)
            {
                cfg_panic("missing value for --exclude");
            }
            push_exclude(cfg, argv[i]);
        }
        else if (strcmp(arg, "--shards") == 0)
        {
            if (++i >= argc || !parse_u32(argv[i], &cfg->shards) || cfg->shards == 0)
            {
                cfg_panic("invalid --shards count");
            }
        }
        else if (strcmp(arg, "--rate") == 0)
        {
            if (++i >= argc || !parse_u64(argv[i], &cfg->rate_pps) || cfg->rate_pps == 0)
            {
                cfg_panic("invalid --rate value");
            }
        }
        else if (strcmp(arg, "--batch") == 0)
        {
            if (++i >= argc || !parse_u64(argv[i], &cfg->pcap_batch) || cfg->pcap_batch == 0)
            {
                cfg_panic("invalid --batch value");
            }
        }
        else if (strcmp(arg, "--sport") == 0)
        {
            if (++i >= argc || !parse_u16(argv[i], &cfg->sport))
            {
                cfg_panic("invalid --sport port");
            }
        }
        else if (strcmp(arg, "--log-level") == 0)
        {
            if (++i >= argc || !parse_log_level(argv[i], &cfg->log_level))
            {
                cfg_panic("invalid --log-level");
            }
        }
        else
        {
            cfg_panic("unknown option '%s'", arg);
        }
    }

    switch (cfg->cmd)
    {
        case MAUI_CMD_DUMP:
            if (cfg->shard)
            {
                cfg_panic("--shard is not valid for 'dump'");
            }
            if (!cfg->target || !cfg->ports || cfg->shards == 0)
            {
                cfg_panic("'dump' requires --target, --ports, and --shards");
            }
            break;

        case MAUI_CMD_TEST:
            if (cfg->shard)
            {
                cfg_panic("--shard is not valid for 'test'");
            }
            if (!cfg->target || !cfg->ports)
            {
                cfg_panic("'test' requires --target and --ports");
            }
            break;

        case MAUI_CMD_SCAN:
            if ((cfg->target != NULL) == (cfg->shard != NULL))
            {
                cfg_panic("'scan' requires exactly one of --target or --shard");
            }
            if (cfg->target && !cfg->ports)
            {
                cfg_panic("'scan --target' requires --ports");
            }
            break;
    }
}
