#include "arpsw.h"

static void on_arp_reply(const maui_arp_entry_t *entry, void *user_data)
{
	maui_tx_handle_t *tx = (maui_tx_handle_t *)user_data;

	if (!tx || !entry)
	{
		return;
	}

	maui_mutex_lock(&tx->tx_lock);
	bool inserted = maui_map_set(&tx->arpcache, entry->ip, maui_val_mac(entry->mac));
	maui_mutex_unlock(&tx->tx_lock);

	if (inserted)
	{
		atomic_fetch_add_explicit(&tx->stats->peers_discovered_with_arp, 1, memory_order_relaxed);
	}
}

static inline void maui_tx_set_state(maui_tx_handle_t *tx, maui_tx_state_t state, maui_tx_error_t err)
{
	if (err != MAUI_TX_SUCCESS)
	{
		atomic_store_explicit(&tx->err, err, memory_order_release);
	}

	atomic_store_explicit(&tx->state, state, memory_order_release);
}

static inline bool maui_tx_check_stop(maui_tx_handle_t *tx)
{
	if (atomic_load_explicit(&tx->stop, memory_order_acquire))
	{
		maui_tx_set_state(tx, MAUI_TX_STATE_INTERRUPTED, MAUI_TX_SUCCESS);
		return true;
	}

	return false;
}

static maui_tx_error_t maui_tx_arp_sweep(maui_tx_handle_t *tx)
{
	if (tx->route.has_gateway || !maui_pool_includes(tx->pool, tx->route.src_ip, tx->route.netmask))
	{
		maui_tx_set_state(tx, MAUI_TX_STATE_SCANNING, MAUI_TX_SUCCESS);
		return MAUI_TX_SUCCESS;
	}

	if (!maui_map_init(&tx->arpcache, 1024))
	{
		LOG_ERROR("Failed to initialize ARP cache map");
		maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_ARP_CACHE_INIT);
		return MAUI_TX_ERROR_ARP_CACHE_INIT;
	}

	maui_arp_sweep_handle_t arp = {0};
	if (maui_arp_sweep_init(&arp, &tx->route, on_arp_reply, tx) != 0)
	{
		LOG_ERROR("Failed to initialize ARP sweep handle on interface %s", tx->route.iface);
		maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_ARP_SWEEP_INIT);
		return MAUI_TX_ERROR_ARP_SWEEP_INIT;
	}

	maui_tx_set_state(tx, MAUI_TX_STATE_ARP_SWEEPING, MAUI_TX_SUCCESS);

	maui_pool_overlap_iter_t *it = NULL;
	uint32_t target_ip = 0;

	while (maui_pool_next_overlap(tx->pool, tx->route.src_ip, tx->route.netmask, &it, &target_ip))
	{
		if (maui_tx_check_stop(tx))
		{
			maui_arp_sweep_destroy(&arp);
			return MAUI_TX_SUCCESS;
		}

		if (target_ip == tx->route.src_ip)
		{
			continue;
		}

		if (maui_arp_broadcast(&arp, target_ip) != 0)
		{
			LOG_ERROR("Failed to broadcast ARP request for " MAUI_IP_FMT, MAUI_IP_ARG(target_ip));
			maui_arp_sweep_destroy(&arp);
			maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_ARP_SEND);
			return MAUI_TX_ERROR_ARP_SEND;
		}

		atomic_fetch_add_explicit(&tx->stats->total_arp_pkts_sent, 1, memory_order_relaxed);
	}

	maui_arp_sweep_destroy(&arp);
	maui_tx_set_state(tx, MAUI_TX_STATE_SCANNING, MAUI_TX_SUCCESS);
	return MAUI_TX_SUCCESS;
}

maui_tx_error_t maui_tx_init(
	maui_tx_handle_t    *tx,
	const maui_route_t  *route,
	uint16_t             sport,
	uint32_t             pcap_batch,
	maui_pool_t         *pool,
	maui_token_bucket_t *tbuck,
	maui_stats_t        *stats,
	maui_tx_callback_t   on_sent,
	void                *on_sent_ud)
{
	LOG_TRACE("Initializing TX handle on source port %" PRIu16 " with batch size %" PRIu32, sport, pcap_batch);

	if (!tx || !route || !pool || !tbuck || !stats || pcap_batch == 0)
	{
		LOG_ERROR("Cannot initialize TX handle: required argument is null or zero");
		return MAUI_TX_ERROR_INVALID_ARG;
	}

	memset(tx, 0, sizeof(*tx));

	tx->route      = *route;
	tx->sport      = sport;
	tx->pcap_batch = pcap_batch;
	tx->pool       = pool;
	tx->tbuck      = tbuck;
	tx->stats      = stats;
	tx->on_sent    = on_sent;
	tx->on_sent_ud = on_sent_ud;

	atomic_init(&tx->state, MAUI_TX_STATE_READY);
	atomic_init(&tx->err, MAUI_TX_SUCCESS);
	atomic_init(&tx->stop, false);

	LOG_TRACE("Creating TX mutex");
	if (!maui_mutex_init(&tx->tx_lock))
	{
		LOG_ERROR("Failed to create TX mutex during initialization");
		return MAUI_TX_ERROR_MUTEX_INIT;
	}

	LOG_TRACE("Opening pcap handle on source port %" PRIu16, tx->sport);
	tx->pcap = maui_pcap_open(&tx->route, tx->sport);
	if (!tx->pcap)
	{
		LOG_ERROR("Failed to open pcap handle on interface %s", tx->route.iface);
		maui_mutex_destroy(&tx->tx_lock);
		return MAUI_TX_ERROR_PCAP_OPEN;
	}

	LOG_DEBUG("Finished initializing TX handle successfully");
	return MAUI_TX_SUCCESS;
}
