#include "tx.h"
#include "../stats.h"
#include "../pcap/pkt.h"
#include "log.h"
#include "route/route.h"
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static inline void ipv4_to_bytes(uint32_t ip, uint8_t out[4])
{
	out[0] = (uint8_t)((ip >> 24) & 0xFF);
	out[1] = (uint8_t)((ip >> 16) & 0xFF);
	out[2] = (uint8_t)((ip >> 8)  & 0xFF);
	out[3] = (uint8_t)(ip & 0xFF);
}

static bool worker_resolve_dst_mac(maui_tx_handle_t *tx, uint32_t dst_ip, uint8_t dst_mac[6])
{
	if (tx->route.gateway.ipv4 != 0)
	{
		memcpy(dst_mac, tx->route.gateway.mac, 6);
		return true;
	}

	char ip_key[16];
	snprintf(ip_key, sizeof(ip_key), MAUI_IPV4_FMT, MAUI_IPV4_ARG_H(dst_ip));

	maui_mutex_lock(&tx->tx_lock);
	maui_val_t *val = maui_map_get(&tx->arpcache, ip_key);
	bool found = (val != NULL);
	if (found)
	{
		uint64_t m = val->as.mac;
		dst_mac[0] = (uint8_t)(m >> 40);
		dst_mac[1] = (uint8_t)(m >> 32);
		dst_mac[2] = (uint8_t)(m >> 24);
		dst_mac[3] = (uint8_t)(m >> 16);
		dst_mac[4] = (uint8_t)(m >> 8);
		dst_mac[5] = (uint8_t)(m);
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
		if (maui_tx_arp_sweep(tx) != MAUI_TX_SUCCESS)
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

	uint8_t src_ip[4];
	ipv4_to_bytes(tx->route.self.ipv4, src_ip);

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
			LOG_TRACE("Skipping target " MAUI_IPV4_FMT " because no MAC address was resolved in the ARP cache", MAUI_IPV4_ARG_H(dst_ip));
			continue;
		}

		uint8_t dst_ip_bytes[4];
		ipv4_to_bytes(dst_ip, dst_ip_bytes);

		struct eth_hdr_t pkt;
		if (maui_pcap_make_syn_pkt(&pkt, tx->route.self.mac, src_ip, tx->sport, dst_mac, dst_ip_bytes, dst_port) != 0)
		{
			LOG_ERROR("Failed to construct TCP SYN packet for " MAUI_IPV4_FMT ":%" PRIu16, MAUI_IPV4_ARG_H(dst_ip), dst_port);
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
			LOG_TRACE("Queued SYN packet to " MAUI_IPV4_FMT ":%" PRIu16 " (%" PRIu64 " packets now in batch)", MAUI_IPV4_ARG_H(dst_ip), dst_port, pending);
		}
		else if (res == MAUI_PCAP_SEND_FLUSHED)
		{
			uint64_t flushed = pending + 1;
			pending = 0;
			worker_record_sent(tx, flushed);
			LOG_TRACE("Flushed full batch of %" PRIu64 " SYN packets ending with " MAUI_IPV4_FMT ":%" PRIu16, flushed, MAUI_IPV4_ARG_H(dst_ip), dst_port);
		}
		else
		{
			LOG_ERROR("Failed to queue or transmit SYN packet to " MAUI_IPV4_FMT ":%" PRIu16, MAUI_IPV4_ARG_H(dst_ip), dst_port);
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
