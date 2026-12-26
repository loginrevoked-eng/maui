#ifndef MAUI_ARPSW_H
#define MAUI_ARPSW_H

#include <pcap/pcap.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pkt.h"
#include "platform.h"
#include "route.h"

typedef struct
{
    uint32_t ip;      /* Host byte order matching route */
    uint8_t  mac[6];
} maui_arp_entry_t;

typedef void (*maui_arp_on_reply_fn)(const maui_arp_entry_t *entry, void *user_data);

typedef struct
{
    pcap_t              *pcap;
    maui_thread_t        rx_thread;
    maui_mutex_t         tx_lock;
    atomic_bool         *stop;
    atomic_bool          running;

    uint8_t              src_mac[6];
    uint8_t              src_ip[4];
    uint8_t              netmask[4];

    maui_arp_on_reply_fn on_reply;
    void                *on_reply_ud;

    atomic_uint_fast64_t sent_count;
    atomic_uint_fast64_t recv_count;
} maui_arp_sweep_handle_t;

int maui_arp_sweep_init(maui_arp_sweep_handle_t *h, const maui_route_t *route, atomic_bool *stop, maui_arp_on_reply_fn on_reply, void *on_reply_ud);
void maui_arp_sweep_destroy(maui_arp_sweep_handle_t *h);
int maui_arp_broadcast(maui_arp_sweep_handle_t *h, uint32_t ip);

#endif /* MAUI_ARPSW_H */
