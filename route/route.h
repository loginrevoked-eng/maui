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

/* Host byte order IPv4 argument */
#define MAUI_IPV4_ARG_H(ip) \
    (((ip) >> 24) & 0xFF), \
    (((ip) >> 16) & 0xFF), \
    (((ip) >> 8)  & 0xFF), \
    ((ip)         & 0xFF)

/* Network byte order IPv4 argument */
#define MAUI_IPV4_ARG_N(ip) \
    ((uint8_t)((ip)         & 0xFF)), \
    ((uint8_t)(((ip) >> 8)  & 0xFF)), \
    ((uint8_t)(((ip) >> 16) & 0xFF)), \
    ((uint8_t)(((ip) >> 24) & 0xFF))

#define MAUI_ROUTE_FMT \
    "Device  : %s\n" \
    "  Subnet  : " MAUI_IPV4_FMT "\n" \
    "  Local   : " MAUI_IPV4_FMT " [" MAUI_MAC_FMT "]\n" \
    "  Gateway : " MAUI_IPV4_FMT " [" MAUI_MAC_FMT "]\n"

/* Host byte order route argument */
#define MAUI_ROUTE_ARG_H(r) \
    (r).iface, \
    MAUI_IPV4_ARG_H((r).self.netmask), \
    MAUI_IPV4_ARG_H((r).self.ipv4), MAUI_MAC_ARG((r).self.mac), \
    MAUI_IPV4_ARG_H((r).gateway.ipv4), MAUI_MAC_ARG((r).gateway.mac)

/* Network byte order route argument */
#define MAUI_ROUTE_ARG_N(r) \
    (r).iface, \
    MAUI_IPV4_ARG_N((r).self.netmask), \
    MAUI_IPV4_ARG_N((r).self.ipv4), MAUI_MAC_ARG((r).self.mac), \
    MAUI_IPV4_ARG_N((r).gateway.ipv4), MAUI_MAC_ARG((r).gateway.mac)

#endif // MAUI_ROUTE_H
