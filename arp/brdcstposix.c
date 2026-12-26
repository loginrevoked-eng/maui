#if !defined(_WIN32)

#include "brdcst.h"
#include "pkt.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static bool maui_arp_find_egress(uint32_t target_ip, char if_name[IFNAMSIZ], uint8_t src_mac[6], uint32_t *src_ip)
{
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) < 0)
    {
        return false;
    }

    bool found = false;
    for (struct ifaddrs *ifa = ifas; ifa != NULL; ifa = ifa->ifa_next)
    {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET || !ifa->ifa_netmask)
        {
            continue;
        }
        if ((ifa->ifa_flags & IFF_UP) == 0 || (ifa->ifa_flags & IFF_LOOPBACK) != 0)
        {
            continue;
        }

        uint32_t ip = ((struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr;
        uint32_t mask = ((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr;

        if ((ip & mask) == (target_ip & mask))
        {
            int fd = socket(AF_INET, SOCK_DGRAM, 0);
            if (fd < 0)
            {
                continue;
            }

            struct ifreq ifr;
            memset(&ifr, 0, sizeof(ifr));
            memcpy(ifr.ifr_name, ifa->ifa_name, strnlen(ifa->ifa_name, sizeof(ifr.ifr_name) - 1));

            if (ioctl(fd, SIOCGIFHWADDR, &ifr) == 0)
            {
                memcpy(if_name, ifr.ifr_name, IFNAMSIZ);
                memcpy(src_mac, ifr.ifr_hwaddr.sa_data, 6);
                *src_ip = ip;
                found = true;
            }
            close(fd);
            if (found)
            {
                break;
            }
        }
    }

    freeifaddrs(ifas);
    return found;
}

bool maui_arp_broadcast(uint32_t addr, uint8_t mac[6])
{
    if (addr == 0 || !mac)
    {
        return false;
    }

    char if_name[IFNAMSIZ];
    uint8_t src_mac[6];
    uint32_t src_ip = 0;

    if (!maui_arp_find_egress(addr, if_name, src_mac, &src_ip))
    {
        return false;
    }

    unsigned int if_index = if_nametoindex(if_name);
    if (if_index == 0)
    {
        return false;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(MAUI_ETH_P_ARP));
    if (fd < 0)
    {
        return false;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(MAUI_ETH_P_ARP);
    sll.sll_ifindex  = (int)if_index;
    sll.sll_halen    = 6;
    memset(sll.sll_addr, 0xFF, 6);

    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0)
    {
        close(fd);
        return false;
    }

    uint8_t sip[4];
    uint8_t dip[4];
    memcpy(sip, &src_ip, 4);
    memcpy(dip, &addr, 4);

    maui_arp_packet_t req;
    if (maui_arp_build_request(&req, src_mac, sip, dip) != 0)
    {
        close(fd);
        return false;
    }

    if (sendto(fd, &req, sizeof(req), 0, (struct sockaddr *)&sll, sizeof(sll)) < 0)
    {
        close(fd);
        return false;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    uint8_t buf[128];
    maui_arp_packet_t rep;

    for (int attempt = 0; attempt < 10; attempt++)
    {
        if (poll(&pfd, 1, 200) <= 0)
        {
            break;
        }

        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0)
        {
            continue;
        }

        if (maui_arp_from_wire(&rep, buf, (size_t)n, MAUI_ARP_OP_REPLY) == 0 &&
            memcmp(rep.arp.spa, dip, 4) == 0 &&
            memcmp(rep.arp.tpa, sip, 4) == 0)
        {
            memcpy(mac, rep.arp.sha, 6);
            close(fd);
            return true;
        }
    }

    close(fd);
    return false;
}

#endif // !_WIN32
