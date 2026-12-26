#ifndef MAUI_ROUTE_H
#define MAUI_ROUTE_H

#include <stdint.h>

typedef struct
{
    uint8_t  mac[6];
    uint32_t ipv4;
    uint32_t netmask;
}
maui_route_endpoint_t;

typedef struct
{
    char                  iface[128];
    maui_route_endpoint_t self;
    maui_route_endpoint_t gateway;
}
maui_route_t;

void maui_route_ntoh(const maui_route_t *net_r, maui_route_t *out);

#define MAUI_MAC_FMT "%02x:%02x:%02x:%02x:%02x:%02x"
#define MAUI_MAC_ARG(m) (m)[0], (m)[1], (m)[2], (m)[3], (m)[4], (m)[5]

#define MAUI_IPV4_FMT "%u.%u.%u.%u"
#define MAUI_IPV4_ARG(ip) \
    (((ip) >> 24) & 0xFF), \
    (((ip) >> 16) & 0xFF), \
    (((ip) >> 8)  & 0xFF), \
    ((ip)         & 0xFF)

#define MAUI_ROUTE_FMT \
    "Device  : %s\n" \
    "  Subnet  : " MAUI_IPV4_FMT "\n" \
    "  Local   : " MAUI_IPV4_FMT " [" MAUI_MAC_FMT "]\n" \
    "  Gateway : " MAUI_IPV4_FMT " [" MAUI_MAC_FMT "]\n"

#define MAUI_ROUTE_ARG(r) \
    (r).iface, \
    MAUI_IPV4_ARG((r).self.netmask), \
    MAUI_IPV4_ARG((r).self.ipv4), MAUI_MAC_ARG((r).self.mac), \
    MAUI_IPV4_ARG((r).gateway.ipv4), MAUI_MAC_ARG((r).gateway.mac)

#endif // MAUI_ROUTE_H
