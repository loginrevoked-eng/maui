#ifndef MAUI_ARP_PLATFORM_H
#define MAUI_ARP_PLATFORM_H

#include "../platform/platform.h"

#include <stddef.h>
#include <stdint.h>

/* Platform raw L2 packet capture / injection */
typedef struct maui_raw_pcap maui_raw_pcap_t;

typedef enum
{
	MAUI_RAW_PCAP_OK      = 0,
	MAUI_RAW_PCAP_TIMEOUT = 1,
	MAUI_RAW_PCAP_BREAK   = 2,
	MAUI_RAW_PCAP_ERR     = -1,
} maui_raw_pcap_status_t;

maui_raw_pcap_t *maui_raw_pcap_open(const char *ifname, const char *bpf_filter, uint32_t netmask, int snaplen, int timeout_ms);
void maui_raw_pcap_close(maui_raw_pcap_t *p);
void maui_raw_pcap_break(maui_raw_pcap_t *p);

bool maui_raw_pcap_send(maui_raw_pcap_t *p, const uint8_t *buf, size_t len);
maui_raw_pcap_status_t maui_raw_pcap_recv(maui_raw_pcap_t *p, const uint8_t **buf, size_t *len);

#endif /* MAUI_ARP_PLATFORM_H */
