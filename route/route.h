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

#endif // MAUI_ROUTE_H
