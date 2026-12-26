#include "pkt.h"
#include "../log/log.h"

#include <string.h>

static inline void maui_put_be16(uint8_t dst[2], uint16_t v)
{
    dst[0] = (uint8_t)(v >> 8);
    dst[1] = (uint8_t)(v & 0xFF);
}

static inline uint16_t maui_get_be16(const uint8_t src[2])
{
    return (uint16_t)(((uint16_t)src[0] << 8) | src[1]);
}

int maui_arp_build_request(maui_arp_packet_t *pkt, uint8_t src_mac[6], uint8_t src_ip[4], uint8_t target_ip[4])
{
    if (pkt == NULL || src_mac == NULL || src_ip == NULL || target_ip == NULL)
    {
        LOG_TRACE("Cannot build ARP request packet due to null argument");
        return 1;
    }

    memset(pkt->eth.dst_mac, 0xFF, 6);
    memcpy(pkt->eth.src_mac, src_mac, 6);
    maui_put_be16(pkt->eth.ethertype, MAUI_ETH_P_ARP);

    maui_put_be16(pkt->arp.htype, MAUI_ARP_HRD_ETHER);
    maui_put_be16(pkt->arp.ptype, MAUI_ETH_P_IP);
    pkt->arp.hlen = 6;
    pkt->arp.plen = 4;
    maui_put_be16(pkt->arp.oper, MAUI_ARP_OP_REQUEST);

    memcpy(pkt->arp.sha, src_mac, 6);
    memcpy(pkt->arp.spa, src_ip, 4);
    memset(pkt->arp.tha, 0x00, 6);
    memcpy(pkt->arp.tpa, target_ip, 4);

    LOG_TRACE("Built Ethernet ARP broadcast request packet");
    return 0;
}

int maui_arp_from_wire(maui_arp_packet_t *pkt, const uint8_t *buf, size_t len, uint16_t oper)
{
    if (pkt == NULL || buf == NULL || len < sizeof(*pkt))
    {
        LOG_TRACE("Ignoring incoming frame because it is shorter than an ARP packet");
        return 1;
    }

    const maui_arp_packet_t *wire = (const maui_arp_packet_t *)buf;

    if (maui_get_be16(wire->eth.ethertype) != MAUI_ETH_P_ARP)
    {
        return 1;
    }

    if (maui_get_be16(wire->arp.htype) != MAUI_ARP_HRD_ETHER ||
        maui_get_be16(wire->arp.ptype) != MAUI_ETH_P_IP ||
        wire->arp.hlen != 6 ||
        wire->arp.plen != 4 ||
        maui_get_be16(wire->arp.oper) != oper)
    {
        return 1;
    }

    memcpy(pkt, wire, sizeof(*pkt));
    LOG_TRACE("Parsed valid ARP packet from wire");
    return 0;
}
