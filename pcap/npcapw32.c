#include "pktcap.h"
#include "cookie.h"
#include "log.h"

#include <pcap/pcap.h>

#ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct maui_pcap
{
    pcap_t          *hndl;
    pcap_send_queue *queue;
    size_t           capacity;
    size_t           count;
    uint8_t          src_ip[4];
    uint16_t         src_port;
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

static int require_wpcap(void)
{
    SetDllDirectoryA("C:\\Windows\\System32\\Npcap");

    HMODULE mod = LoadLibraryA("wpcap.dll");
    if (!mod) {
        LOG_ERROR("Npcap library wpcap.dll could not be found on the system");
        return 1;
    }

    FreeLibrary(mod);
    return 0;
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

    if (require_wpcap() != 0) {
        return NULL;
    }

    if (batch_cap == 0) {
        batch_cap = 1;
    }

    const size_t entry_bytes = sizeof(struct pcap_pkthdr) + SYN_ETH_PKT_LEN;
    if (batch_cap > (size_t)UINT_MAX / entry_bytes) {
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

    u_int total_bytes = (u_int)(batch_cap * entry_bytes);
    ctx->queue = pcap_sendqueue_alloc(total_bytes);
    if (!ctx->queue) {
        LOG_ERROR("Failed to allocate Npcap send queue for %zu packets (%u bytes)", batch_cap, total_bytes);
        pcap_close(ctx->hndl);
        free(ctx);
        return NULL;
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
    if (!ctx || !ctx->hndl || !ctx->queue) {
        return MAUI_PCAP_SEND_INVALID_ARG;
    }

    if (ctx->count == 0 || ctx->queue->len == 0) {
        ctx->count      = 0;
        ctx->queue->len = 0;
        return MAUI_PCAP_SEND_OK;
    }

    LOG_TRACE("Flushing %zu queued packets (%u bytes) to the network", ctx->count, ctx->queue->len);

    u_int sent = pcap_sendqueue_transmit(ctx->hndl, ctx->queue, 0);
    maui_pcap_send_error_t status = MAUI_PCAP_SEND_OK;

    if (sent < ctx->queue->len) {
        LOG_ERROR("Send queue transmitted only %u of %u bytes: %s",
                  sent, ctx->queue->len, pcap_geterr(ctx->hndl));
        status = MAUI_PCAP_SEND_ERR;
    }

    ctx->queue->len = 0;
    ctx->count      = 0;
    return status;
}

maui_pcap_send_error_t maui_pcap_send(maui_pcap_t *ctx, struct eth_hdr_t *pkt)
{
    if (!ctx || !ctx->hndl || !ctx->queue || !pkt) {
        return MAUI_PCAP_SEND_INVALID_ARG;
    }

    if (ctx->count >= ctx->capacity) {
        maui_pcap_send_error_t err = maui_pcap_flush(ctx);
        if (err != MAUI_PCAP_SEND_OK) {
            return err;
        }
    }

    maui_pcap_sign_pkt(pkt);

    uint8_t bytes[SYN_ETH_PKT_LEN];
    size_t len = eth_to_bytes(pkt, bytes, sizeof(bytes));
    if (len == 0) {
        LOG_ERROR("Failed to serialize outgoing SYN packet");
        return MAUI_PCAP_SEND_SERIALIZE_ERR;
    }

    struct pcap_pkthdr hdr = {0};
    hdr.caplen = (bpf_u_int32)len;
    hdr.len    = (bpf_u_int32)len;

    if (pcap_sendqueue_queue(ctx->queue, &hdr, bytes) == -1) {
        maui_pcap_send_error_t err = maui_pcap_flush(ctx);
        if (err != MAUI_PCAP_SEND_OK) {
            return err;
        }
        if (pcap_sendqueue_queue(ctx->queue, &hdr, bytes) == -1) {
            LOG_ERROR("Serialized packet is too large to fit into the send queue");
            return MAUI_PCAP_SEND_ERR;
        }
    }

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
    if (ctx->queue) {
        maui_pcap_flush(ctx);
        pcap_sendqueue_destroy(ctx->queue);
    }
    if (ctx->hndl) {
        pcap_close(ctx->hndl);
    }
    free(ctx);
}
