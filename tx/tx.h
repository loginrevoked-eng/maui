#ifndef MAUI_TX_H
#define MAUI_TX_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include "../stats.h"
#include "../pcap/pktcap.h"
#include "containers/map.h"
#include "../platform/platform.h"
#include "pool.h"
#include "tbuck.h"
#include "route/route.h"


typedef enum 
{
	MAUI_TX_STATE_ARP_SWEEP_NEEDED = 0,
	MAUI_TX_STATE_ARP_SWEEPING,
	MAUI_TX_STATE_ARP_SWEEP_DONE,
	MAUI_TX_STATE_ACTIVE,
	MAUI_TX_STATE_ADDRESS_POOL_EXHAUSTED,
	MAUI_TX_STATE_INTERRUPTED,
	MAUI_TX_STATE_ERROR
} 
maui_tx_state_t;

typedef enum 
{
	MAUI_TX_SUCCESS = 0,
	MAUI_TX_ERROR_INVALID_ARG,
	MAUI_TX_ERROR_TBUCK_INIT,
	MAUI_TX_ERROR_MUTEX_INIT,
	MAUI_TX_ERROR_THREAD_CREATE,
	MAUI_TX_ERROR_THREAD_JOIN,
	MAUI_TX_ERROR_PCAP_OPEN,
	MAUI_TX_ERROR_PCAP_SEND,
	MAUI_TX_ERROR_PCAP_FLUSH,
	MAUI_TX_ERROR_ARP_CACHE_INIT,
	MAUI_TX_ERROR_ARP_SWEEP_INIT,
	MAUI_TX_ERROR_ARP_SEND,
	MAUI_TX_ERROR_ARP_LOOKUP,
	MAUI_TX_ERROR_PKT_BUILD,
	MAUI_TX_ERROR_POOL
} 
maui_tx_error_t;

typedef void (*maui_tx_callback_t)(uint32_t addr, uint16_t port, void *ud);

typedef struct 
{
	/* Network & packet I/O */
	maui_pcap_t        *pcap;
	maui_route_t        route;
	maui_map_t          arpcache;
	uint64_t            pcap_batch;
	uint16_t            sport;

	/* Scan dependencies */
	maui_pool_t        *pool;
	maui_tbuck_t       *tbuck;
	maui_stats_t       *stats;
	maui_tx_callback_t  on_sent;
	void               *on_sent_ud;

	/* Lifecycle & thread sync */
	maui_thread_t       thread;
	maui_mutex_t        tx_lock;
	atomic_uint         state;
	atomic_uint         err;
	atomic_bool        *stop;
	const char         *errmsg;
} 
maui_tx_handle_t;

void            maui_tx_set_state(maui_tx_handle_t *tx, maui_tx_state_t state, maui_tx_error_t err, const char *errmsg);
bool            maui_tx_check_stop(maui_tx_handle_t *tx);
maui_tx_error_t maui_tx_arp_sweep(maui_tx_handle_t *tx);
maui_tx_error_t maui_tx_init(maui_tx_handle_t *tx, const maui_route_t *route, uint16_t sport, uint32_t pcap_batch, uint64_t rate_pps, maui_pool_t *pool, maui_stats_t *stats, atomic_bool *stop, maui_tx_callback_t on_sent, void *on_sent_ud);
maui_tx_error_t maui_tx_start(maui_tx_handle_t *tx);
maui_tx_error_t maui_tx_stop(maui_tx_handle_t *tx);
maui_tx_error_t maui_tx_wait(maui_tx_handle_t *tx);
maui_tx_error_t maui_tx_close(maui_tx_handle_t *tx);
int             maui_tx_worker(void *arg);

#endif
