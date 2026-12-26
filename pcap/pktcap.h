#ifndef MAUI_PKTCAP_H
#define MAUI_PKTCAP_H

#include <stddef.h>
#include <stdint.h>

#include "pkt.h"
#include "../route/route.h"

typedef struct maui_pcap maui_pcap_t;

typedef enum
{
    MAUI_PCAP_SEND_OK = 0,
    MAUI_PCAP_SEND_QUEUED,
    MAUI_PCAP_SEND_FLUSHED,
    MAUI_PCAP_SEND_INVALID_ARG,
    MAUI_PCAP_SEND_SERIALIZE_ERR,
    MAUI_PCAP_SEND_ERR,
} maui_pcap_send_error_t;

typedef enum
{
    MAUI_PCAP_RECV_ERR = -1,
    MAUI_PCAP_RECV_IGNORE = 0,
    MAUI_PCAP_RECV_CLOSED,
    MAUI_PCAP_RECV_OPEN,
    MAUI_PCAP_RECV_TIMEOUT,
} maui_pcap_recv_error_t;

maui_pcap_t *maui_pcap_open(const maui_route_t *r, uint16_t src_port, size_t batch_cap);
void maui_pcap_close(maui_pcap_t *ctx);

maui_pcap_send_error_t maui_pcap_send(maui_pcap_t *ctx, struct eth_hdr_t *pkt);
maui_pcap_send_error_t maui_pcap_flush(maui_pcap_t *ctx);
maui_pcap_recv_error_t maui_pcap_recv(maui_pcap_t *ctx, uint32_t *addr, uint16_t *port);

#endif /* MAUI_PCAP_H */
