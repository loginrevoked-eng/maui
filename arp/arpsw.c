#include "arpsw.h"
#include "log.h"

#if defined(_WIN32)
    #include <winsock2.h>
#else
    #include <arpa/inet.h>
#endif

#include <string.h>

#define MAUI_ARP_SNAPLEN     64
#define MAUI_ARP_TIMEOUT_MS  50

static bool same_subnet_be(const uint8_t a[4], const uint8_t b[4], const uint8_t mask[4])
{
    for (int i = 0; i < 4; i++) {
        if ((a[i] & mask[i]) != (b[i] & mask[i])) {
            return false;
        }
    }
    return true;
}

static bool is_valid_unicast_target(const uint8_t ip[4], const uint8_t self[4], const uint8_t mask[4])
{
    if (!same_subnet_be(ip, self, mask) || memcmp(ip, self, 4) == 0) {
        return false;
    }

    bool all_zero_host = true;
    bool all_ones_host = true;
    for (int i = 0; i < 4; i++) {
        uint8_t host_bits = (uint8_t)(ip[i] & ~mask[i]);
        uint8_t host_mask = (uint8_t)(~mask[i]);
        if (host_bits != 0) {
            all_zero_host = false;
        }
        if (host_bits != host_mask) {
            all_ones_host = false;
        }
    }

    return !all_zero_host && !all_ones_host;
}

static void *arp_rx_worker(void *arg)
{
    maui_arp_sweep_handle_t *h = (maui_arp_sweep_handle_t *)arg;

    while (atomic_load_explicit(&h->running, memory_order_acquire) &&
           h->stop && !atomic_load_explicit(h->stop, memory_order_acquire)) {
        struct pcap_pkthdr *hdr = NULL;
        const u_char *data = NULL;

        int st = pcap_next_ex(h->pcap, &hdr, &data);
        if (st == 0) {
            continue;
        }
        if (st != 1 || !hdr || !data) {
            break;
        }
        if (!atomic_load_explicit(&h->running, memory_order_acquire) ||
            !h->stop || atomic_load_explicit(h->stop, memory_order_acquire)) {
            break;
        }

        maui_arp_packet_t pkt;
        if (maui_arp_from_wire(&pkt, data, hdr->caplen, MAUI_ARP_OP_REPLY) != 0) {
            continue;
        }

        if (memcmp(pkt.eth.dst_mac, h->src_mac, 6) != 0 ||
            memcmp(pkt.arp.tpa, h->src_ip, 4) != 0 ||
            !same_subnet_be(pkt.arp.spa, h->src_ip, h->netmask)) {
            continue;
        }

        atomic_fetch_add_explicit(&h->recv_count, 1, memory_order_relaxed);
        LOG_TRACE("Received ARP reply from %u.%u.%u.%u (%02x:%02x:%02x:%02x:%02x:%02x)",
                  pkt.arp.spa[0], pkt.arp.spa[1], pkt.arp.spa[2], pkt.arp.spa[3],
                  pkt.arp.sha[0], pkt.arp.sha[1], pkt.arp.sha[2],
                  pkt.arp.sha[3], pkt.arp.sha[4], pkt.arp.sha[5]);

        if (h->on_reply) {
            uint32_t sender_ip_be = 0;
            memcpy(&sender_ip_be, pkt.arp.spa, 4);

            maui_arp_entry_t entry;
            entry.ip = ntohl(sender_ip_be);
            memcpy(entry.mac, pkt.arp.sha, 6);
            h->on_reply(&entry, h->on_reply_ud);
        }
    }

    return NULL;
}

int maui_arp_sweep_init(maui_arp_sweep_handle_t *h, const maui_route_t *route, atomic_bool *stop, maui_arp_on_reply_fn on_reply, void *on_reply_ud)
{
    if (!h || !route || !stop || *route->iface == '\0') {
        LOG_ERROR("Cannot initialize ARP sweep due to invalid arguments");
        return 1;
    }

    memset(h, 0, sizeof(*h));

    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    h->pcap = pcap_open_live(route->iface, MAUI_ARP_SNAPLEN, 0, MAUI_ARP_TIMEOUT_MS, errbuf);
    if (!h->pcap) {
        LOG_ERROR("Failed to open pcap on %s: %s", route->iface, errbuf);
        return 1;
    }

    struct bpf_program fp;
    if (pcap_compile(h->pcap, &fp, "arp", 1, (bpf_u_int32)route->self.netmask) != 0) {
        LOG_ERROR("Failed to compile ARP BPF filter: %s", pcap_geterr(h->pcap));
        pcap_close(h->pcap);
        h->pcap = NULL;
        return 1;
    }

    if (pcap_setfilter(h->pcap, &fp) != 0) {
        LOG_ERROR("Failed to attach ARP BPF filter: %s", pcap_geterr(h->pcap));
        pcap_freecode(&fp);
        pcap_close(h->pcap);
        h->pcap = NULL;
        return 1;
    }
    pcap_freecode(&fp);

    if (!maui_mutex_init(&h->tx_lock)) {
        pcap_close(h->pcap);
        h->pcap = NULL;
        return 1;
    }

    uint32_t src_ip_be = htonl(route->self.ipv4);
    uint32_t netmask_be = htonl(route->self.netmask);
    memcpy(h->src_mac, route->self.mac, 6);
    memcpy(h->src_ip, &src_ip_be, 4);
    memcpy(h->netmask, &netmask_be, 4);

    h->on_reply = on_reply;
    h->on_reply_ud = on_reply_ud;
    h->stop = stop;

    atomic_init(&h->running, true);
    atomic_init(&h->sent_count, 0);
    atomic_init(&h->recv_count, 0);

    if (!maui_thread_create(&h->rx_thread, arp_rx_worker, h)) {
        LOG_ERROR("Failed to spawn ARP RX worker thread on %s", route->iface);
        maui_mutex_destroy(&h->tx_lock);
        pcap_close(h->pcap);
        h->pcap = NULL;
        return 1;
    }

    LOG_DEBUG("ARP sweep handle initialized on %s", route->iface);
    return 0;
}

void maui_arp_sweep_destroy(maui_arp_sweep_handle_t *h)
{
    if (!h || !h->pcap) {
        return;
    }

    atomic_store_explicit(&h->running, false, memory_order_release);
    pcap_breakloop(h->pcap);
    (void)maui_thread_join(h->rx_thread, NULL);

    maui_mutex_destroy(&h->tx_lock);
    pcap_close(h->pcap);
    memset(h, 0, sizeof(*h));
}

int maui_arp_broadcast(maui_arp_sweep_handle_t *h, uint32_t ip)
{
    if (!h || !h->pcap) {
        return 1;
    }

    uint32_t dst_ip_be = htonl(ip);
    uint8_t dst_ip[4];
    memcpy(dst_ip, &dst_ip_be, 4);

    if (!is_valid_unicast_target(dst_ip, h->src_ip, h->netmask)) {
        return 1;
    }

    maui_arp_packet_t pkt;
    if (maui_arp_build_request(&pkt, h->src_mac, h->src_ip, dst_ip) != 0) {
        return 1;
    }

    maui_mutex_lock(&h->tx_lock);
    int rc = pcap_sendpacket(h->pcap, (const u_char *)&pkt, (int)sizeof(pkt));
    maui_mutex_unlock(&h->tx_lock);

    if (rc != 0) {
        return 1;
    }

    atomic_fetch_add_explicit(&h->sent_count, 1, memory_order_relaxed);
    return 0;
}
