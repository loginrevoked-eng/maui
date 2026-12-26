#include "tx.h"
#include "arpsw.h"
#include "log.h"
#include "pkt.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static void on_arp_reply(const maui_arp_entry_t *entry, void *user_data)
{
	maui_tx_handle_t *tx = (maui_tx_handle_t *)user_data;

	if (!tx || !entry)
	{
		LOG_TRACE("Ignoring empty ARP reply callback invocation");
		return;
	}

	LOG_TRACE("Received ARP reply from " MAUI_IP_FMT " and recording its MAC address in the cache", MAUI_IP_ARG(entry->ip));

	maui_mutex_lock(&tx->tx_lock);
	bool inserted = maui_map_set(&tx->arpcache, entry->ip, maui_val_mac(entry->mac));
	maui_mutex_unlock(&tx->tx_lock);

	if (inserted)
	{
		LOG_DEBUG("Discovered a new local peer at " MAUI_IP_FMT " via ARP", MAUI_IP_ARG(entry->ip));
		atomic_fetch_add_explicit(&tx->stats->peers_discovered_with_arp, 1, memory_order_relaxed);
	}
	else
	{
		LOG_TRACE("Updated existing ARP cache entry for " MAUI_IP_FMT, MAUI_IP_ARG(entry->ip));
	}
}

static maui_tx_error_t worker_arp_sweep(maui_tx_handle_t *tx)
{
	LOG_TRACE("Checking whether a local ARP sweep is required before scanning");

	if (tx->route.has_gateway || !maui_pool_includes(tx->pool, tx->route.src_ip, tx->route.netmask))
	{
		LOG_DEBUG("Skipping ARP sweep because traffic uses a gateway or no targets lie on the local subnet");
		maui_tx_set_state(tx, MAUI_TX_STATE_ARP_SWEEP_DONE, MAUI_TX_SUCCESS, NULL);
		return MAUI_TX_SUCCESS;
	}

	LOG_TRACE("Allocating ARP cache map with capacity for 1024 entries");
	if (!maui_map_init(&tx->arpcache, 1024))
	{
		LOG_ERROR("Failed to initialize the ARP cache map");
		maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_ARP_CACHE_INIT, "failed to initialize ARP cache map");
		return MAUI_TX_ERROR_ARP_CACHE_INIT;
	}

	LOG_TRACE("Initializing ARP sweep handle on interface %s", tx->route.iface);
	maui_arp_sweep_handle_t arp = {0};
	if (maui_arp_sweep_init(&arp, &tx->route, on_arp_reply, tx) != 0)
	{
		LOG_ERROR("Failed to initialize the ARP sweep handle on interface %s", tx->route.iface);
		maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_ARP_SWEEP_INIT, "failed to initialize ARP sweep handle");
		return MAUI_TX_ERROR_ARP_SWEEP_INIT;
	}

	LOG_DEBUG("Starting ARP sweep across overlapping local subnet targets on interface %s", tx->route.iface);
	maui_tx_set_state(tx, MAUI_TX_STATE_ARP_SWEEPING, MAUI_TX_SUCCESS, NULL);

	maui_pool_overlap_iter_t *it = NULL;
	uint32_t target_ip = 0;

	while (maui_pool_next_overlap(tx->pool, tx->route.src_ip, tx->route.netmask, &it, &target_ip))
	{
		if (maui_tx_check_stop(tx))
		{
			LOG_DEBUG("Stopping ARP sweep early because a stop signal was received");
			maui_arp_sweep_destroy(&arp);
			return MAUI_TX_SUCCESS;
		}

		if (target_ip == tx->route.src_ip)
		{
			LOG_TRACE("Skipping our own source address " MAUI_IP_FMT " during the ARP sweep", MAUI_IP_ARG(target_ip));
			continue;
		}

		LOG_TRACE("Broadcasting ARP request for local target " MAUI_IP_FMT, MAUI_IP_ARG(target_ip));
		if (maui_arp_broadcast(&arp, target_ip) != 0)
		{
			LOG_ERROR("Failed to broadcast ARP request for " MAUI_IP_FMT, MAUI_IP_ARG(target_ip));
			maui_arp_sweep_destroy(&arp);
			maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_ARP_SEND, "failed to broadcast ARP request");
			return MAUI_TX_ERROR_ARP_SEND;
		}

		atomic_fetch_add_explicit(&tx->stats->total_arp_pkts_sent, 1, memory_order_relaxed);
	}

	LOG_TRACE("Tearing down ARP sweep handle after probing all local subnet targets");
	maui_arp_sweep_destroy(&arp);

	LOG_DEBUG("ARP sweep completed on interface %s", tx->route.iface);
	maui_tx_set_state(tx, MAUI_TX_STATE_ARP_SWEEP_DONE, MAUI_TX_SUCCESS, NULL);
	return MAUI_TX_SUCCESS;
}

static bool worker_resolve_dst_mac(maui_tx_handle_t *tx, uint32_t dst_ip, uint8_t dst_mac[6])
{
	if (tx->route.has_gateway)
	{
		memcpy(dst_mac, tx->route.gateway_mac, 6);
		return true;
	}

	maui_mutex_lock(&tx->tx_lock);
	maui_val_t *val = maui_map_get(&tx->arpcache, dst_ip);
	bool found = (val != NULL);
	if (found)
	{
		memcpy(dst_mac, val->mac, 6);
	}
	maui_mutex_unlock(&tx->tx_lock);

	return found;
}

static void worker_record_sent(maui_tx_handle_t *tx, uint64_t flushed)
{
	uint_fast64_t total = atomic_fetch_add_explicit(&tx->stats->total_pkts_sent, flushed, memory_order_relaxed) + flushed;
	uint_fast64_t start = atomic_load_explicit(&tx->stats->stime, memory_order_relaxed);
	uint_fast64_t now   = (uint_fast64_t)maui_now_ns();

	if (now > start && start > 0)
	{
		uint_fast64_t elapsed_ns = now - start;
		unsigned int pps = (unsigned int)(((double)total * 1e9) / (double)elapsed_ns);
		atomic_store_explicit(&tx->stats->epps, pps, memory_order_relaxed);
		LOG_TRACE("Updated effective transmission rate to %u packets per second across %" PRIu64 " total packets", pps, (uint64_t)total);
	}
}

static bool worker_flush_pending(maui_tx_handle_t *tx, uint64_t *pending)
{
	if (*pending == 0)
	{
		return true;
	}

	LOG_TRACE("Waiting on token bucket before flushing %" PRIu64 " queued packets", *pending);
	maui_tbuck_consume_blocking(tx->tbuck, *pending);

	LOG_TRACE("Flushing %" PRIu64 " queued packets to the network interface", *pending);
	if (maui_pcap_flush(tx->pcap) != MAUI_PCAP_SEND_OK)
	{
		LOG_ERROR("Failed to flush %" PRIu64 " queued packets on interface %s", *pending, tx->route.iface);
		maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_PCAP_FLUSH, "failed to flush packet send queue");
		return false;
	}

	worker_record_sent(tx, *pending);
	*pending = 0;
	return true;
}

int maui_tx_worker(void *arg)
{
	maui_tx_handle_t *tx = (maui_tx_handle_t *)arg;

	if (!tx)
	{
		LOG_ERROR("Transmitter worker thread started with a null handle");
		return 1;
	}

	LOG_DEBUG("Transmitter worker thread started on interface %s using source port %" PRIu16, tx->route.iface, tx->sport);

	if (atomic_load_explicit(&tx->state, memory_order_acquire) == MAUI_TX_STATE_ARP_SWEEP_NEEDED)
	{
		if (worker_arp_sweep(tx) != MAUI_TX_SUCCESS)
		{
			LOG_ERROR("Transmitter worker exiting because the ARP sweep encountered an error");
			return 1;
		}
		if (maui_tx_check_stop(tx))
		{
			LOG_DEBUG("Transmitter worker exiting after stop signal during ARP sweep");
			return 0;
		}
	}

	LOG_DEBUG("Recording scan start timestamp and entering active SYN scanning loop on interface %s", tx->route.iface);
	atomic_store_explicit(&tx->stats->stime, (uint_fast64_t)maui_now_ns(), memory_order_relaxed);
	maui_tx_set_state(tx, MAUI_TX_STATE_ACTIVE, MAUI_TX_SUCCESS, NULL);

	uint64_t pending = 0;

	while (!maui_tx_check_stop(tx))
	{
		uint32_t dst_ip = 0;
		uint16_t dst_port = 0;

		if (!maui_pool_next(tx->pool, &dst_ip, &dst_port))
		{
			LOG_DEBUG("Target address pool has been exhausted");
			if (!worker_flush_pending(tx, &pending))
			{
				return 1;
			}
			maui_tx_set_state(tx, MAUI_TX_STATE_ADDRESS_POOL_EXHAUSTED, MAUI_TX_SUCCESS, NULL);
			return 0;
		}

		uint8_t dst_mac[6];
		if (!worker_resolve_dst_mac(tx, dst_ip, dst_mac))
		{
			LOG_TRACE("Skipping target " MAUI_IP_FMT " because no MAC address was resolved in the ARP cache", MAUI_IP_ARG(dst_ip));
			continue;
		}

		struct eth_hdr_t pkt;
		if (maui_pkt_build_syn(&pkt, &tx->route, dst_mac, dst_ip, tx->sport, dst_port) != 0)
		{
			LOG_ERROR("Failed to construct TCP SYN packet for " MAUI_IP_FMT ":%" PRIu16, MAUI_IP_ARG(dst_ip), dst_port);
			maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_PKT_BUILD, "failed to build outgoing SYN packet");
			return 1;
		}

		if (pending + 1 >= tx->pcap_batch)
		{
			LOG_TRACE("Batch threshold of %" PRIu64 " packets reached and pacing via token bucket before auto-flush", tx->pcap_batch);
			maui_tbuck_consume_blocking(tx->tbuck, pending + 1);
		}

		maui_pcap_send_error_t res = maui_pcap_send(tx->pcap, &pkt);
		if (res == MAUI_PCAP_SEND_QUEUED)
		{
			pending++;
			LOG_TRACE("Queued SYN packet to " MAUI_IP_FMT ":%" PRIu16 " (%" PRIu64 " packets now in batch)", MAUI_IP_ARG(dst_ip), dst_port, pending);
		}
		else if (res == MAUI_PCAP_SEND_FLUSHED)
		{
			uint64_t flushed = pending + 1;
			pending = 0;
			worker_record_sent(tx, flushed);
			LOG_TRACE("Flushed full batch of %" PRIu64 " SYN packets ending with " MAUI_IP_FMT ":%" PRIu16, flushed, MAUI_IP_ARG(dst_ip), dst_port);
		}
		else
		{
			LOG_ERROR("Failed to queue or transmit SYN packet to " MAUI_IP_FMT ":%" PRIu16, MAUI_IP_ARG(dst_ip), dst_port);
			maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_PCAP_SEND, "failed to send SYN packet via pcap");
			return 1;
		}

		if (tx->on_sent)
		{
			tx->on_sent(dst_ip, dst_port, tx->on_sent_ud);
		}
	}

	LOG_DEBUG("Stop flag detected in active scanning loop and flushing any remaining queued packets");
	if (!worker_flush_pending(tx, &pending))
	{
		return 1;
	}

	LOG_DEBUG("Transmitter worker thread exiting cleanly after interruption");
	return 0;
}
