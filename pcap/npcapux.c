#define _GNU_SOURCE

#include "pktcap.h"
#include "cookie.h"
#include "log.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

struct maui_pcap
{
    pcap_t         *hndl;
    uint8_t        *packets;
    struct iovec   *iovs;
    struct mmsghdr *msgs;
    size_t          capacity;
    size_t          count;
    uint8_t         src_ip[4];
    uint16_t        src_port;
};

static inline void write_u32_be(uint8_t *buf, uint32_t value)
{
    buf[0] = (uint8_t)(value >> 24);
    buf[1] = (uint8_t)((value >> 16) & 0xFF);
    buf[2] = (uint8_t)((value >> 8) & 0xFF);
    buf[3] = (uint8_t)(value & 0xFF);
}

static inline uint32_t read_u32_be(const uint8_t *buf)
{
    return ((uint32_t)buf[0] << 24) |
           ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8)  |
           (uint32_t)buf[3];
}

static pcap_t *open_handle(const maui_route_t *r)
{
    if (!r || *r->iface == '\0') {
        LOG_ERROR("Cannot open capture handle because the route interface is invalid");
        return NULL;
    }

    LOG_DEBUG("Opening live capture handle on interface %s", r->iface);

    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *handle = pcap_open_live(r->iface, 65535, 1, 1000, errbuf);
    if (!handle) {
        LOG_ERROR("Failed to open live capture on %s: %s", r->iface, errbuf);
        return NULL;
    }

    return handle;
}

static int set_filters(pcap_t *hndl, uint16_t src_port)
{
    if (!hndl) {
        LOG_ERROR("Cannot apply BPF filter to a NULL capture handle");
        return 1;
    }

    char expr[32];
    snprintf(expr, sizeof(expr), "tcp dst port %u", src_port);

    struct bpf_program filter = {0};
    if (pcap_compile(hndl, &filter, expr, 1, PCAP_NETMASK_UNKNOWN) == -1) {
        LOG_ERROR("Failed to compile BPF filter '%s': %s", expr, pcap_geterr(hndl));
        return 1;
    }

    if (pcap_setfilter(hndl, &filter) == -1) {
        LOG_ERROR("Failed to apply BPF filter '%s': %s", expr, pcap_geterr(hndl));
        pcap_freecode(&filter);
        return 1;
    }

    LOG_DEBUG("Applied BPF filter '%s'", expr);
    pcap_freecode(&filter);
    return 0;
}

maui_pcap_t *maui_pcap_open(const maui_route_t *r, uint16_t src_port, size_t batch_cap)
{
    LOG_TRACE("Initializing pcap session on %s using source port %u with batch size %zu",
              (r && r->iface[0]) ? r->iface : "unknown interface", src_port, batch_cap);

    if (batch_cap == 0) {
        batch_cap = 1;
    }

    if (batch_cap > (size_t)UINT_MAX || batch_cap > SIZE_MAX / sizeof(struct mmsghdr)) {
        LOG_ERROR("Requested batch capacity of %zu packets exceeds maximum queue size", batch_cap);
        return NULL;
    }

    maui_pcap_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        return NULL;
    }

    ctx->hndl = open_handle(r);
    if (!ctx->hndl) {
        free(ctx);
        return NULL;
    }

    if (set_filters(ctx->hndl, src_port) != 0) {
        pcap_close(ctx->hndl);
        free(ctx);
        return NULL;
    }

    ctx->packets = malloc(batch_cap * SYN_ETH_PKT_LEN);
    ctx->iovs    = calloc(batch_cap, sizeof(struct iovec));
    ctx->msgs    = calloc(batch_cap, sizeof(struct mmsghdr));

    if (!ctx->packets || !ctx->iovs || !ctx->msgs) {
        free(ctx->packets);
        free(ctx->iovs);
        free(ctx->msgs);
        pcap_close(ctx->hndl);
        free(ctx);
        return NULL;
    }

    for (size_t i = 0; i < batch_cap; ++i) {
        ctx->iovs[i].iov_base           = ctx->packets + i * SYN_ETH_PKT_LEN;
        ctx->iovs[i].iov_len            = SYN_ETH_PKT_LEN;
        ctx->msgs[i].msg_hdr.msg_iov    = &ctx->iovs[i];
        ctx->msgs[i].msg_hdr.msg_iovlen = 1;
    }

    write_u32_be(ctx->src_ip, r->self.ipv4);
    ctx->src_port = src_port;
    ctx->capacity = batch_cap;
    ctx->count    = 0;

    LOG_DEBUG("Pcap session ready on %s from %u.%u.%u.%u:%u with a %zu-packet send queue",
              r->iface, ctx->src_ip[0], ctx->src_ip[1], ctx->src_ip[2], ctx->src_ip[3],
              ctx->src_port, ctx->capacity);
    return ctx;
}

maui_pcap_send_error_t maui_pcap_flush(maui_pcap_t *ctx)
{
    if (!ctx || !ctx->hndl || !ctx->packets) {
        return MAUI_PCAP_SEND_INVALID_ARG;
    }

    if (ctx->count == 0) {
        return MAUI_PCAP_SEND_OK;
    }

    maui_pcap_send_error_t status = MAUI_PCAP_SEND_OK;
    int fd = pcap_fileno(ctx->hndl);

    LOG_TRACE("Flushing %zu queued packets to the network via %s",
              ctx->count, (fd >= 0) ? "sendmmsg" : "pcap_sendpacket");

    if (fd >= 0) {
        size_t offset = 0;
        while (offset < ctx->count) {
            unsigned int rem = (unsigned int)(ctx->count - offset);
            int sent = sendmmsg(fd, ctx->msgs + offset, rem, 0);
            if (sent < 0) {
                if (errno == EINTR) {
                    continue;
                }
                LOG_ERROR("Batch transmit failed after sending %zu of %zu packets: %s",
                          offset, ctx->count, strerror(errno));
                status = MAUI_PCAP_SEND_ERR;
                break;
            }
            if (sent == 0) {
                LOG_ERROR("Batch transmit stalled after sending %zu of %zu packets",
                          offset, ctx->count);
                status = MAUI_PCAP_SEND_ERR;
                break;
            }
            offset += (size_t)sent;
        }
    } else {
        for (size_t i = 0; i < ctx->count; ++i) {
            if (pcap_sendpacket(ctx->hndl, ctx->packets + i * SYN_ETH_PKT_LEN, SYN_ETH_PKT_LEN) != 0) {
                LOG_ERROR("Failed to transmit packet from batch: %s", pcap_geterr(ctx->hndl));
                status = MAUI_PCAP_SEND_ERR;
                break;
            }
        }
    }

    ctx->count = 0;
    return status;
}

maui_pcap_send_error_t maui_pcap_send(maui_pcap_t *ctx, struct eth_hdr_t *pkt)
{
    if (!ctx || !ctx->hndl || !ctx->packets || !pkt) {
        return MAUI_PCAP_SEND_INVALID_ARG;
    }

    if (ctx->count >= ctx->capacity) {
        maui_pcap_send_error_t err = maui_pcap_flush(ctx);
        if (err != MAUI_PCAP_SEND_OK) {
            return err;
        }
    }

    maui_pcap_sign_pkt(pkt);

    uint8_t *dst = ctx->packets + ctx->count * SYN_ETH_PKT_LEN;
    size_t len = eth_to_bytes(pkt, dst, SYN_ETH_PKT_LEN);
    if (len != SYN_ETH_PKT_LEN) {
        LOG_ERROR("Failed to serialize outgoing SYN packet");
        return MAUI_PCAP_SEND_SERIALIZE_ERR;
    }

    ctx->iovs[ctx->count].iov_len = len;
    ctx->count++;

    LOG_TRACE("Queued SYN packet to %u.%u.%u.%u:%u (%zu of %zu in batch)",
              pkt->ip.dst_ip[0], pkt->ip.dst_ip[1], pkt->ip.dst_ip[2], pkt->ip.dst_ip[3],
              pkt->ip.tcp.dst_port, ctx->count, ctx->capacity);

    if (ctx->count >= ctx->capacity) {
        maui_pcap_send_error_t err = maui_pcap_flush(ctx);
        return (err == MAUI_PCAP_SEND_OK) ? MAUI_PCAP_SEND_FLUSHED : err;
    }

    return MAUI_PCAP_SEND_QUEUED;
}

maui_pcap_recv_error_t maui_pcap_recv(maui_pcap_t *ctx, uint32_t *addr, uint16_t *port)
{
    if (!ctx || !ctx->hndl) {
        return MAUI_PCAP_RECV_ERR;
    }

    struct pcap_pkthdr *header;
    const u_char *pkt_data;
    int res = pcap_next_ex(ctx->hndl, &header, &pkt_data);

    if (res == 0) {
        LOG_TRACE("Receive poll timed out with no incoming packets");
        return MAUI_PCAP_RECV_TIMEOUT;
    }

    if (res < 0) {
        LOG_ERROR("Error while reading next packet from capture handle: %s", pcap_geterr(ctx->hndl));
        return MAUI_PCAP_RECV_ERR;
    }

    struct eth_hdr_t eth;
    if (eth_from_wire(&eth, (size_t)header->caplen, (const uint8_t *)pkt_data) != 0) {
        LOG_TRACE("Ignored malformed or non-TCP frame (%u bytes captured)", header->caplen);
        return MAUI_PCAP_RECV_IGNORE;
    }

    if (memcmp(eth.ip.dst_ip, ctx->src_ip, 4) != 0 ||
        eth.ip.tcp.dst_port != ctx->src_port) {
        LOG_TRACE("Ignored packet not addressed to local endpoint %u.%u.%u.%u:%u",
                  ctx->src_ip[0], ctx->src_ip[1], ctx->src_ip[2], ctx->src_ip[3], ctx->src_port);
        return MAUI_PCAP_RECV_IGNORE;
    }

    if (maui_pcap_check_cookie(&eth) != 0) {
        LOG_DEBUG("Dropped incoming packet from %u.%u.%u.%u:%u due to invalid SYN cookie",
                  eth.ip.src_ip[0], eth.ip.src_ip[1], eth.ip.src_ip[2], eth.ip.src_ip[3],
                  eth.ip.tcp.src_port);
        return MAUI_PCAP_RECV_IGNORE;
    }

    uint16_t f = eth.ip.tcp.flags;
    if ((f & TCP_FLAG_SYN_ACK) == TCP_FLAG_SYN_ACK || (f & PKT_TCP_RST)) {
        bool is_rst = (f & PKT_TCP_RST) != 0;
        LOG_TRACE("Received %s reply from %u.%u.%u.%u:%u",
                  is_rst ? "RST" : "SYN-ACK",
                  eth.ip.src_ip[0], eth.ip.src_ip[1], eth.ip.src_ip[2], eth.ip.src_ip[3],
                  eth.ip.tcp.src_port);
        if (addr) {
            *addr = read_u32_be(eth.ip.src_ip);
        }
        if (port) {
            *port = eth.ip.tcp.src_port;
        }
        return is_rst ? MAUI_PCAP_RECV_CLOSED : MAUI_PCAP_RECV_OPEN;
    }

    LOG_TRACE("Ignored TCP packet from %u.%u.%u.%u:%u without SYN-ACK or RST flags",
              eth.ip.src_ip[0], eth.ip.src_ip[1], eth.ip.src_ip[2], eth.ip.src_ip[3],
              eth.ip.tcp.src_port);
    return MAUI_PCAP_RECV_IGNORE;
}

void maui_pcap_close(maui_pcap_t *ctx)
{
    if (!ctx) {
        return;
    }
    LOG_TRACE("Closing pcap session on port %u with %zu unsent packets remaining",
              ctx->src_port, ctx->count);
    if (ctx->hndl) {
        maui_pcap_flush(ctx);
        pcap_close(ctx->hndl);
    }
    free(ctx->packets);
    free(ctx->iovs);
    free(ctx->msgs);
    free(ctx);
}
