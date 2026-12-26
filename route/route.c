#include "route.h"

#include <string.h>

static inline uint32_t maui_bswap32(uint32_t x)
{
    return ((x & 0x000000FFU) << 24) |
           ((x & 0x0000FF00U) << 8)  |
           ((x & 0x00FF0000U) >> 8)  |
           ((x & 0xFF000000U) >> 24);
}

void maui_route_ntoh(const maui_route_t *net_r, maui_route_t *out)
{
    if (!net_r || !out)
    {
        return;
    }

    if (net_r != out)
    {
        memcpy(out, net_r, sizeof(*out));
    }

    out->self.ipv4       = maui_bswap32(net_r->self.ipv4);
    out->self.netmask    = maui_bswap32(net_r->self.netmask);
    out->gateway.ipv4    = maui_bswap32(net_r->gateway.ipv4);
    out->gateway.netmask = maui_bswap32(net_r->gateway.netmask);
}
