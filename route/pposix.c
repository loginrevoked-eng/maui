#if !defined(_WIN32)

#include "platform.h"
#include "../arp/brdcst.h"
#include "../log/log.h"

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static bool maui_posix_iface_ipv4(int fd, const char *name, unsigned long request, uint32_t *out)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    size_t n = strnlen(name, sizeof(ifr.ifr_name) - 1);
    memcpy(ifr.ifr_name, name, n);

    if (ioctl(fd, request, &ifr) < 0)
    {
        LOG_TRACE("Failed to query IPv4 address parameter on interface %s", name);
        return false;
    }

    *out = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr;
    return true;
}

static bool maui_posix_find_default_route(maui_route_t *r)
{
    LOG_TRACE("Opening system routing table to find default IPv4 gateway");
    FILE *f = fopen("/proc/net/route", "r");
    if (!f)
    {
        LOG_TRACE("Unable to open /proc/net/route");
        return false;
    }

    char line[512];
    char iface[IFNAMSIZ];
    unsigned long dest = 0;
    unsigned long gateway = 0;
    unsigned long flags = 0;
    unsigned long mask = 0;

    if (!fgets(line, sizeof(line), f))
    {
        LOG_TRACE("Routing table file was empty");
        fclose(f);
        return false;
    }

    bool found = false;
    while (fgets(line, sizeof(line), f))
    {
        if (sscanf(line, "%15s %lx %lx %lx %*d %*d %*d %lx", iface, &dest, &gateway, &flags, &mask) != 5)
        {
            continue;
        }

        if (dest == 0 && (flags & 1) && gateway != 0)
        {
            snprintf(r->iface, sizeof(r->iface), "%s", iface);
            r->gateway.ipv4 = (uint32_t)gateway;
            r->self.netmask = (uint32_t)mask;
            found = true;
            LOG_TRACE("Found default gateway route on interface %s", r->iface);
            break;
        }
    }

    if (!found)
    {
        LOG_TRACE("No active default IPv4 gateway route found in routing table");
    }

    fclose(f);
    return found;
}

static bool maui_posix_fill_self(int fd, maui_route_t *r)
{
    LOG_TRACE("Querying local hardware address, IPv4 address, and subnet mask for %s", r->iface);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, r->iface, strnlen(r->iface, sizeof(ifr.ifr_name) - 1));

    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0)
    {
        LOG_TRACE("Failed to read hardware address for interface %s", r->iface);
        return false;
    }
    memcpy(r->self.mac, ifr.ifr_hwaddr.sa_data, sizeof(r->self.mac));

    if (!maui_posix_iface_ipv4(fd, r->iface, SIOCGIFADDR, &r->self.ipv4))
    {
        LOG_TRACE("Failed to read local IPv4 address for interface %s", r->iface);
        return false;
    }

    if (!maui_posix_iface_ipv4(fd, r->iface, SIOCGIFNETMASK, &r->self.netmask))
    {
        LOG_TRACE("Failed to read subnet mask for interface %s", r->iface);
        return false;
    }

    LOG_TRACE("Loaded local endpoint configuration for %s", r->iface);
    return true;
}

bool maui_load_eth_route(maui_route_t *r)
{
    if (!r)
    {
        LOG_TRACE("Cannot load route into a null route structure");
        return false;
    }
    memset(r, 0, sizeof(*r));

    LOG_TRACE("Starting POSIX Ethernet route discovery");

    if (!maui_posix_find_default_route(r))
    {
        return false;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
    {
        LOG_TRACE("Failed to open control socket for interface queries");
        return false;
    }

    bool ok = maui_posix_fill_self(fd, r);
    close(fd);

    if (!ok)
    {
        return false;
    }

    LOG_TRACE("Broadcasting ARP request to resolve gateway hardware address");
    if (!maui_arp_broadcast(r->gateway.ipv4, r->gateway.mac))
    {
        LOG_TRACE("Failed to resolve gateway hardware address via ARP broadcast");
        return false;
    }

    LOG_TRACE("POSIX Ethernet route discovery succeeded");
    return true;
}

#endif // !_WIN32
