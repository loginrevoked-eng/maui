#ifndef MAUI_RX_H
#define MAUI_RX_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include "../stats.h"
#include "../pcap/pktcap.h"
#include "../platform/platform.h"
#include "set.h"

typedef enum
{
	MAUI_RX_STATE_READY = 0,
	MAUI_RX_STATE_SCANNING,
	MAUI_RX_STATE_INTERRUPTED,
	MAUI_RX_STATE_ERROR
}
maui_rx_state_t;

typedef enum
{
	MAUI_RX_SUCCESS = 0,
	MAUI_RX_ERROR_INVALID_ARG,
	MAUI_RX_ERROR_MUTEX_INIT,
	MAUI_RX_ERROR_SET_INIT,
	MAUI_RX_ERROR_THREAD_CREATE,
	MAUI_RX_ERROR_THREAD_JOIN,
	MAUI_RX_ERROR_PCAP_OPEN,
	MAUI_RX_ERROR_PCAP_RECV
}
maui_rx_error_t;

typedef void (*maui_rx_callback_t)(uint32_t addr, uint16_t port, bool is_open, void *ud);

typedef struct
{
	/* Network & packet I/O */
	maui_pcap_t        *pcap;
	maui_route_t        route;
	uint16_t            sport;

	/* Scan dependencies */
	maui_stats_t       *stats;
	maui_set_t          open;
	maui_set_t          unique;
	maui_rx_callback_t  on_recv;
	void               *on_recv_ud;

	/* Lifecycle & thread sync */
	maui_thread_t       thread;
	maui_mutex_t        rx_lock;
	atomic_uint         state;
	atomic_uint         err;
	atomic_bool        *stop;
}
maui_rx_handle_t;

/* rx/producer.c */
bool            maui_rx_push_open(maui_rx_handle_t *rx, uint32_t addr, uint16_t port);
bool            maui_rx_pop_open(maui_rx_handle_t *rx, uint32_t *addr, uint16_t *port);
bool            maui_rx_push_unique(maui_rx_handle_t *rx, uint32_t addr);
bool            maui_rx_pop_unique(maui_rx_handle_t *rx, uint32_t *addr);

/* rx/worker.c */
void           *maui_rx_worker(void *arg);

/* rx/rx.c */
void            maui_rx_set_state(maui_rx_handle_t *rx, maui_rx_state_t state, maui_rx_error_t err);
bool            maui_rx_check_stop(maui_rx_handle_t *rx);
maui_rx_error_t maui_rx_init(maui_rx_handle_t *rx, const maui_route_t *route, uint16_t sport, maui_stats_t *stats, atomic_bool *stop, maui_rx_callback_t on_recv, void *on_recv_ud);
maui_rx_error_t maui_rx_start(maui_rx_handle_t *rx);
maui_rx_error_t maui_rx_stop(maui_rx_handle_t *rx);
maui_rx_error_t maui_rx_wait(maui_rx_handle_t *rx);
maui_rx_error_t maui_rx_close(maui_rx_handle_t *rx);

#endif
