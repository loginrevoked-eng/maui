#if defined(_WIN32)

#include "platform.h"
#include "log.h"

#include <pcap/pcap.h>
#include <stdbool.h>
#include <stdlib.h>

struct maui_raw_pcap
{
    pcap_t *hndl;
};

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

maui_raw_pcap_t *maui_raw_pcap_open(const char *ifname, const char *bpf_filter, uint32_t netmask, int snaplen, int timeout_ms)
{
    if (!ifname || *ifname == '\0') {
        LOG_ERROR("Cannot open raw capture handle because interface is invalid");
        return NULL;
    }

    if (require_wpcap() != 0) {
        return NULL;
    }

    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    int snap = (snaplen > 0) ? snaplen : 65535;
    int to_ms = (timeout_ms > 0) ? timeout_ms : 50;

    pcap_t *handle = pcap_open_live(ifname, snap, 1, to_ms, errbuf);
    if (!handle) {
        LOG_ERROR("Failed to open raw live capture on %s: %s", ifname, errbuf);
        return NULL;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        LOG_ERROR("Interface %s does not use Ethernet link-layer headers", ifname);
        pcap_close(handle);
        return NULL;
    }

    if (bpf_filter && bpf_filter[0] != '\0') {
        struct bpf_program filter = {0};
        bpf_u_int32 mask = netmask ? (bpf_u_int32)netmask : PCAP_NETMASK_UNKNOWN;

        if (pcap_compile(handle, &filter, bpf_filter, 1, mask) == -1) {
            LOG_ERROR("Failed to compile BPF filter '%s': %s", bpf_filter, pcap_geterr(handle));
            pcap_close(handle);
            return NULL;
        }

        if (pcap_setfilter(handle, &filter) == -1) {
            LOG_ERROR("Failed to apply BPF filter '%s': %s", bpf_filter, pcap_geterr(handle));
            pcap_freecode(&filter);
            pcap_close(handle);
            return NULL;
        }

        LOG_DEBUG("Applied BPF filter '%s' on %s", bpf_filter, ifname);
        pcap_freecode(&filter);
    }

    maui_raw_pcap_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        pcap_close(handle);
        return NULL;
    }

    ctx->hndl = handle;
    return ctx;
}

void maui_raw_pcap_close(maui_raw_pcap_t *p)
{
    if (!p) {
        return;
    }
    if (p->hndl) {
        pcap_close(p->hndl);
    }
    free(p);
}

void maui_raw_pcap_break(maui_raw_pcap_t *p)
{
    if (p && p->hndl) {
        pcap_breakloop(p->hndl);
    }
}

bool maui_raw_pcap_send(maui_raw_pcap_t *p, const uint8_t *buf, size_t len)
{
    if (!p || !p->hndl || !buf || len == 0) {
        return false;
    }

    if (pcap_sendpacket(p->hndl, (const u_char *)buf, (int)len) != 0) {
        LOG_ERROR("Failed to send raw packet (%zu bytes): %s", len, pcap_geterr(p->hndl));
        return false;
    }

    return true;
}

maui_raw_pcap_status_t maui_raw_pcap_recv(maui_raw_pcap_t *p, const uint8_t **buf, size_t *len)
{
    if (!p || !p->hndl || !buf || !len) {
        return MAUI_RAW_PCAP_ERR;
    }

    *buf = NULL;
    *len = 0;

    struct pcap_pkthdr *header = NULL;
    const u_char *pkt_data = NULL;
    int res = pcap_next_ex(p->hndl, &header, &pkt_data);

    if (res == 1) {
        *buf = (const uint8_t *)pkt_data;
        *len = (size_t)header->caplen;
        return MAUI_RAW_PCAP_OK;
    }
    if (res == 0) {
        return MAUI_RAW_PCAP_TIMEOUT;
    }
    if (res == PCAP_ERROR_BREAK) {
        return MAUI_RAW_PCAP_BREAK;
    }

    LOG_ERROR("Error while reading next raw packet: %s", pcap_geterr(p->hndl));
    return MAUI_RAW_PCAP_ERR;
}

#endif /* _WIN32 */
