#if defined(_WIN32)

#include "platform.h"
#include "../arp/brdcst.h"
#include "../log/log.h"

#include <winsock2.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static PIP_ADAPTER_ADDRESSES maui_win32_fetch_adapters(void)
{
    ULONG buf_len = 15000;
    LOG_TRACE("Allocating initial adapter table buffer of %lu bytes", buf_len);

    PIP_ADAPTER_ADDRESSES adapters = (PIP_ADAPTER_ADDRESSES)malloc(buf_len);
    if (!adapters)
    {
        LOG_TRACE("Failed to allocate memory for Windows adapter list");
        return NULL;
    }

    ULONG flags = GAA_FLAG_SKIP_ANYCAST |
                  GAA_FLAG_SKIP_MULTICAST |
                  GAA_FLAG_SKIP_DNS_SERVER |
                  GAA_FLAG_INCLUDE_GATEWAYS;

    ULONG ret = GetAdaptersAddresses(AF_INET, flags, NULL, adapters, &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW)
    {
        LOG_TRACE("Adapter buffer too small, resizing to %lu bytes and retrying", buf_len);
        free(adapters);
        adapters = (PIP_ADAPTER_ADDRESSES)malloc(buf_len);
        if (!adapters)
        {
            LOG_TRACE("Failed to allocate resized memory for Windows adapter list");
            return NULL;
        }
        ret = GetAdaptersAddresses(AF_INET, flags, NULL, adapters, &buf_len);
    }

    if (ret != ERROR_SUCCESS)
    {
        LOG_TRACE("Windows failed to query network adapters with status code %lu", ret);
        free(adapters);
        return NULL;
    }

    LOG_TRACE("Successfully fetched Windows network adapter list");
    return adapters;
}

static bool maui_win32_extract_unicast_ipv4(PIP_ADAPTER_ADDRESSES adapter, uint32_t *ipv4, uint32_t *netmask)
{
    for (PIP_ADAPTER_UNICAST_ADDRESS ua = adapter->FirstUnicastAddress; ua != NULL; ua = ua->Next)
    {
        if (ua->Address.lpSockaddr->sa_family != AF_INET)
        {
            continue;
        }

        struct sockaddr_in *sa_in = (struct sockaddr_in *)ua->Address.lpSockaddr;
        *ipv4 = sa_in->sin_addr.s_addr;

        ULONG mask = 0;
        if (ConvertLengthToIpv4Mask(ua->OnLinkPrefixLength, &mask) == NO_ERROR)
        {
            *netmask = (uint32_t)mask;
        }

        if (*ipv4 != 0)
        {
            LOG_TRACE("Extracted local IPv4 address with prefix length %u", (unsigned int)ua->OnLinkPrefixLength);
            return true;
        }
    }

    LOG_TRACE("No valid unicast IPv4 address found on adapter");
    return false;
}

static uint32_t maui_win32_extract_gateway_ipv4(PIP_ADAPTER_ADDRESSES adapter)
{
    for (PIP_ADAPTER_GATEWAY_ADDRESS_LH ga = adapter->FirstGatewayAddress; ga != NULL; ga = ga->Next)
    {
        if (ga->Address.lpSockaddr->sa_family == AF_INET)
        {
            struct sockaddr_in *sa_in = (struct sockaddr_in *)ga->Address.lpSockaddr;
            LOG_TRACE("Found IPv4 default gateway entry on adapter");
            return sa_in->sin_addr.s_addr;
        }
    }

    LOG_TRACE("No IPv4 gateway address found on adapter");
    return 0;
}

static PIP_ADAPTER_ADDRESSES maui_win32_find_eth_adapter(PIP_ADAPTER_ADDRESSES adapters, maui_route_t *r)
{
    LOG_TRACE("Scanning adapters for an active Ethernet interface with a default gateway");

    for (PIP_ADAPTER_ADDRESSES curr = adapters; curr != NULL; curr = curr->Next)
    {
        if (curr->IfType != IF_TYPE_ETHERNET_CSMACD ||
            curr->OperStatus != IfOperStatusUp ||
            !curr->FirstGatewayAddress)
        {
            continue;
        }

        LOG_TRACE("Inspecting active Ethernet adapter %s", curr->AdapterName);

        uint32_t ipv4 = 0;
        uint32_t netmask = 0;
        if (!maui_win32_extract_unicast_ipv4(curr, &ipv4, &netmask))
        {
            continue;
        }

        snprintf(r->iface, sizeof(r->iface), "\\Device\\NPF_%s", curr->AdapterName);
        memcpy(r->self.mac, curr->PhysicalAddress, sizeof(r->self.mac));
        r->self.ipv4 = ipv4;
        r->self.netmask = netmask;

        LOG_TRACE("Selected Ethernet interface %s", r->iface);
        return curr;
    }

    LOG_TRACE("No active Ethernet adapter with a default gateway was found");
    return NULL;
}

static bool maui_win32_fill_gateway(PIP_ADAPTER_ADDRESSES adapter, maui_route_t *r)
{
    uint32_t gw_ipv4 = maui_win32_extract_gateway_ipv4(adapter);
    if (gw_ipv4 == 0)
    {
        return false;
    }

    LOG_TRACE("Broadcasting ARP request to resolve gateway hardware address");
    if (!maui_arp_broadcast(gw_ipv4, r->gateway.mac))
    {
        LOG_TRACE("Failed to resolve gateway hardware address via ARP broadcast");
        return false;
    }

    r->gateway.ipv4 = gw_ipv4;
    LOG_TRACE("Resolved gateway hardware address successfully");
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

    LOG_TRACE("Starting Windows Ethernet route discovery");

    PIP_ADAPTER_ADDRESSES adapters = maui_win32_fetch_adapters();
    if (!adapters)
    {
        return false;
    }

    PIP_ADAPTER_ADDRESSES eth = maui_win32_find_eth_adapter(adapters, r);
    bool ok = (eth != NULL) && maui_win32_fill_gateway(eth, r);

    free(adapters);
    LOG_TRACE("Windows Ethernet route discovery %s", ok ? "succeeded" : "failed");
    return ok;
}

#endif // _WIN32
