#ifndef MAUI_STATS_H
#define MAUI_STATS_H

#include <inttypes.h>
#include <stdatomic.h>
#include <time.h>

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

#define MAUI_STATS_FMT \
	"______________________summary______________________\n" \
	"  Elapsed time     : %" PRIuFAST64 "s\n" \
	"  Effective rate   : %" PRIuFAST64 " pps\n" \
	"  Packets sent     : %" PRIuFAST64 "\n" \
	"  ARP packets sent : %" PRIuFAST64 "\n" \
	"  ARP peers found  : %" PRIuFAST64 "\n" \
	"  Packets received : %" PRIuFAST64 "\n" \
	"  Alive hosts      : %" PRIuFAST64 "\n" \
	"  Unique hosts     : %" PRIuFAST64 "\n" \
	"  Open ports       : %" PRIuFAST64

#define MAUI_STATS_ARG(s) \
	((uint_fast64_t)time(NULL) - atomic_load_explicit(&(s)->stime, memory_order_relaxed)), \
	atomic_load_explicit(&(s)->epps, memory_order_relaxed), \
	atomic_load_explicit(&(s)->total_pkts_sent, memory_order_relaxed), \
	atomic_load_explicit(&(s)->total_arp_pkts_sent, memory_order_relaxed), \
	atomic_load_explicit(&(s)->peers_discovered_with_arp, memory_order_relaxed), \
	atomic_load_explicit(&(s)->total_pkts_recv, memory_order_relaxed), \
	atomic_load_explicit(&(s)->alive_hosts, memory_order_relaxed), \
	atomic_load_explicit(&(s)->unique_alive_hosts, memory_order_relaxed), \
	atomic_load_explicit(&(s)->open_ports, memory_order_relaxed)

#endif
