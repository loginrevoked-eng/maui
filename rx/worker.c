#include "rx.h"
#include "../stats.h"

#include "log.h"

void *maui_rx_worker(void *arg)
{
	maui_rx_handle_t *rx = (maui_rx_handle_t *)arg;

	LOG_DEBUG("Starting RX worker thread on interface %s", rx->route.iface);
	maui_rx_set_state(rx, MAUI_RX_STATE_SCANNING, MAUI_RX_SUCCESS);

	while (!maui_rx_check_stop(rx))
	{
		uint32_t addr = 0;
		uint16_t port = 0;

		maui_pcap_recv_error_t res = maui_pcap_recv(rx->pcap, &addr, &port);

		if (res == MAUI_PCAP_RECV_TIMEOUT || res == MAUI_PCAP_RECV_IGNORE)
		{
			continue;
		}

		if (res == MAUI_PCAP_RECV_ERR)
		{
			LOG_ERROR("Failed to receive packet on interface %s", rx->route.iface);
			maui_rx_set_state(rx, MAUI_RX_STATE_ERROR, MAUI_RX_ERROR_PCAP_RECV);
			break;
		}

		if (res == MAUI_PCAP_RECV_OPEN || res == MAUI_PCAP_RECV_CLOSED)
		{
			bool is_open = (res == MAUI_PCAP_RECV_OPEN);
			atomic_fetch_add_explicit(&rx->stats->total_pkts_recv, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&rx->stats->alive_hosts, 1, memory_order_relaxed);

			maui_rx_push_unique(rx, addr);

			if (is_open)
			{
				maui_rx_push_open(rx, addr, port);
			}

			if (rx->on_recv)
			{
				rx->on_recv(addr, port, is_open, rx->on_recv_ud);
			}
		}
	}

	LOG_DEBUG("RX worker thread exiting");
	return NULL;
}
