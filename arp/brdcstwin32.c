#if defined(_WIN32)

#include "brdcst.h"

#include <winsock2.h>
#include <iphlpapi.h>
#include <string.h>

bool maui_arp_broadcast(uint32_t addr, uint8_t mac[6])
{
    if (addr == 0 || !mac)
    {
        return false;
    }

    ULONG raw_mac[2] = {0};
    ULONG mac_len = 6;
    if (SendARP((IPAddr)addr, 0, raw_mac, &mac_len) != NO_ERROR || mac_len != 6)
    {
        return false;
    }

    memcpy(mac, raw_mac, 6);
    return true;
}

#endif // _WIN32
