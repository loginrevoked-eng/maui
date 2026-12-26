#include "tx.h"
#include "arpsw.h"
#include "log.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void on_arp_reply(const maui_arp_entry_t *entry, void *user_data)
{
	maui_tx_handle_t *tx = (maui_tx_handle_t *)user_data;

	if (!tx || !entry)
	{
		return;
	}

	char ip_key[16];
	snprintf(ip_key, sizeof(ip_key), MAUI_IPV4_FMT, MAUI_IPV4_ARG_H(entry->ip));

	maui_mutex_lock(&tx->tx_lock);
	bool inserted = maui_map_set(&tx->arpcache, ip_key, maui_val_mac(entry->mac));
	maui_mutex_unlock(&tx->tx_lock);

	if (inserted)
	{
		atomic_fetch_add_explicit(&tx->stats->peers_discovered_with_arp, 1, memory_order_relaxed);
	}
}

maui_tx_error_t maui_tx_arp_sweep(maui_tx_handle_t *tx)
{
	if (tx->route.gateway.ipv4 != 0 ||
	    !maui_pool_includes(tx->pool, tx->route.self.ipv4, tx->route.self.netmask))
	{
		maui_tx_set_state(tx, MAUI_TX_STATE_ARP_SWEEP_DONE, MAUI_TX_SUCCESS, NULL);
		return MAUI_TX_SUCCESS;
	}

	if (!maui_map_init(&tx->arpcache, 1024))
	{
		LOG_ERROR("Failed to initialize ARP cache map");
		maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_ARP_CACHE_INIT, "Failed to initialize ARP cache map");
		return MAUI_TX_ERROR_ARP_CACHE_INIT;
	}

	maui_arp_sweep_handle_t arp = {0};
	if (maui_arp_sweep_init(&arp, &tx->route, tx->stop, on_arp_reply, tx) != 0)
	{
		LOG_ERROR("Failed to initialize ARP sweep handle on interface %s", tx->route.iface);
		maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_ARP_SWEEP_INIT, "Failed to initialize ARP sweep handle");
		return MAUI_TX_ERROR_ARP_SWEEP_INIT;
	}

	maui_tx_set_state(tx, MAUI_TX_STATE_ARP_SWEEPING, MAUI_TX_SUCCESS, NULL);

	maui_pool_overlap_iter_t *it = NULL;
	uint32_t target_ip = 0;

	while (maui_pool_next_overlap(tx->pool, tx->route.self.ipv4, tx->route.self.netmask, &it, &target_ip))
	{
		if (maui_tx_check_stop(tx))
		{
			maui_arp_sweep_destroy(&arp);
			return MAUI_TX_SUCCESS;
		}

		if (target_ip == tx->route.self.ipv4)
		{
			continue;
		}

		if (maui_arp_broadcast(&arp, target_ip) != 0)
		{
			LOG_ERROR("Failed to broadcast ARP request for " MAUI_IPV4_FMT, MAUI_IPV4_ARG_H(target_ip));
			maui_arp_sweep_destroy(&arp);
			maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_ARP_SEND, "Failed to broadcast ARP request");
			return MAUI_TX_ERROR_ARP_SEND;
		}

		atomic_fetch_add_explicit(&tx->stats->total_arp_pkts_sent, 1, memory_order_relaxed);
	}

	maui_arp_sweep_destroy(&arp);
	maui_tx_set_state(tx, MAUI_TX_STATE_ARP_SWEEP_DONE, MAUI_TX_SUCCESS, NULL);
	return MAUI_TX_SUCCESS;
}
maui_tx_error_t maui_tx_init(
	maui_tx_handle_t   *tx,
	const maui_route_t *route,
	uint16_t            sport,
	uint32_t            pcap_batch,
	uint64_t            rate_pps,
	maui_pool_t        *pool,
	maui_stats_t       *stats,
	atomic_bool        *stop,
	maui_tx_callback_t  on_sent,
	void               *on_sent_ud)
{
	LOG_TRACE("Initializing TX handle on source port %" PRIu16 " with batch size %" PRIu32, sport, pcap_batch);

	if (!tx || !route || !pool || !stats || !stop || pcap_batch == 0 || rate_pps == 0)
	{
		LOG_ERROR("Cannot initialize TX handle: required argument is null or zero");
		return MAUI_TX_ERROR_INVALID_ARG;
	}

	memset(tx, 0, sizeof(*tx));

	tx->route      = *route;
	tx->sport      = sport;
	tx->pcap_batch = pcap_batch;
	tx->pool       = pool;
	tx->stats      = stats;
	tx->stop       = stop;
	tx->on_sent    = on_sent;
	tx->on_sent_ud = on_sent_ud;

	atomic_init(&tx->state, MAUI_TX_STATE_ARP_SWEEP_NEEDED);
	atomic_init(&tx->err, MAUI_TX_SUCCESS);

	LOG_TRACE("Creating token bucket at %" PRIu64 " pps", rate_pps);
	tx->tbuck = maui_tbuck_create(rate_pps, rate_pps);
	if (!tx->tbuck)
	{
		LOG_ERROR("Failed to create token bucket");
		return MAUI_TX_ERROR_TBUCK_INIT;
	}

	LOG_TRACE("Creating TX mutex");
	if (!maui_mutex_init(&tx->tx_lock))
	{
		LOG_ERROR("Failed to create TX mutex during initialization");
		maui_tbuck_destroy(tx->tbuck);
		tx->tbuck = NULL;
		return MAUI_TX_ERROR_MUTEX_INIT;
	}

	LOG_TRACE("Opening pcap handle on source port %" PRIu16, tx->sport);
	tx->pcap = maui_pcap_open(&tx->route, tx->sport, (size_t)tx->pcap_batch);
	if (!tx->pcap)
	{
		LOG_ERROR("Failed to open pcap handle on interface %s", tx->route.iface);
		maui_mutex_destroy(&tx->tx_lock);
		maui_tbuck_destroy(tx->tbuck);
		tx->tbuck = NULL;
		return MAUI_TX_ERROR_PCAP_OPEN;
	}

	LOG_DEBUG("Finished initializing TX handle successfully");
	return MAUI_TX_SUCCESS;
}
