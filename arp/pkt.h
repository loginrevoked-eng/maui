#ifndef MAUI_ARP_PKT_H
#define MAUI_ARP_PKT_H

#include <stddef.h>
#include <stdint.h>

#define MAUI_ETH_P_ARP       0x0806
#define MAUI_ETH_P_IP        0x0800
#define MAUI_ARP_HRD_ETHER   1
#define MAUI_ARP_OP_REQUEST  1
#define MAUI_ARP_OP_REPLY    2

typedef struct
{
    uint8_t dst_mac[6];
    uint8_t src_mac[6];
    uint8_t ethertype[2];
}
maui_arp_eth_hdr_t;

typedef struct
{
    uint8_t htype[2];
    uint8_t ptype[2];
    uint8_t hlen;
    uint8_t plen;
    uint8_t oper[2];
    uint8_t sha[6];
    uint8_t spa[4];
    uint8_t tha[6];
    uint8_t tpa[4];
}
maui_arp_hdr_t;

typedef struct
{
    maui_arp_eth_hdr_t eth;
    maui_arp_hdr_t     arp;
}
maui_arp_packet_t;

int maui_arp_build_request(maui_arp_packet_t *pkt, uint8_t src_mac[6], uint8_t src_ip[4], uint8_t target_ip[4]);
int maui_arp_from_wire(maui_arp_packet_t *pkt, const uint8_t *buf, size_t len, uint16_t oper);

#endif // MAUI_ARP_PKT_H
