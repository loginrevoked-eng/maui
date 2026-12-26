#ifndef MAUI_STATS_H
#define MAUI_STATS_H

#include <stdatomic.h>

typedef struct
{
	/* Timing & throughput */
	atomic_uint_fast64_t stime;
	atomic_uint_fast64_t epps;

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

#endif
