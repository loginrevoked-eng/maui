#ifndef MAUI_MUX_H
#define MAUI_MUX_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include "platform.h"
#include "rx/rx.h"
#include "tx/tx.h"

typedef struct
{
	/* TX counters */
	atomic_uint_fast64_t total_arp_pkts_sent;
	atomic_uint_fast64_t total_pkts_sent;
	atomic_uint_fast64_t peers_discovered_with_arp;

	/* RX counters */
	atomic_uint_fast64_t total_pkts_recv;
	atomic_uint_fast64_t alive_hosts;
	atomic_uint_fast64_t unique_alive_hosts;
	atomic_uint_fast64_t open_ports;
}
maui_stats_t;

typedef struct
{
	/* Network & packet I/O */
	maui_route_t        route;
	uint64_t            pcap_batch;
	uint64_t            rate_pps;
	uint16_t            sport;

	/* Scan dependencies */
	maui_pool_t        *pool;
	maui_stats_t        stats;
	maui_tx_handle_t    tx;
	maui_rx_handle_t    rx;
	maui_tx_callback_t  on_sent;
	void               *on_sent_ud;
	maui_rx_callback_t  on_recv;
	void               *on_recv_ud;

	/* Lifecycle & thread sync */
	maui_mutex_t        mux_lock;
	atomic_bool         stop;
}
maui_mux_t;

int  maui_mux_start(maui_mux_t *mux);
void maui_mux_stop(maui_mux_t *mux);
int  maui_mux_wait_tx(maui_mux_t *mux);
int  maui_mux_wait_rx(maui_mux_t *mux);
void maui_mux_close(maui_mux_t *mux);

#endif
