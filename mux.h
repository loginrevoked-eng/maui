#ifndef MAUI_MUX_H
#define MAUI_MUX_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include "platform/platform.h"
#include "stats.h"
#include "rx/rx.h"
#include "tx/tx.h"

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
	atomic_bool        *stop;
	maui_mutex_t        mux_lock;
}
maui_mux_t;

int  maui_mux_start(maui_mux_t *mux, atomic_bool *stop);
void maui_mux_stop(maui_mux_t *mux);
int  maui_mux_wait_tx(maui_mux_t *mux);
int  maui_mux_wait_rx(maui_mux_t *mux);
void maui_mux_close(maui_mux_t *mux);

#endif
