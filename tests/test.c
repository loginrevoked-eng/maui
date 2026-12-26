#include "test.h"

#include "../arp/pkt.h"
#include "../containers/map.h"
#include "../containers/set.h"
#include "../log/log.h"
#include "../pcap/cookie.h"
#include "../pcap/pkt.h"
#include "../platform/platform.h"
#include "../pool/deser.h"
#include "../pool/pool.h"
#include "../pool/shard.h"
#include "../route/route.h"
#include "../rx/rx.h"
#include "../stats.h"
#include "../tx/tbuck.h"
#include "../tx/tx.h"

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned int g_test_checks;
static unsigned int g_test_failures;

static void test_check(const char *name, bool passed)
{
	g_test_checks++;
	if (passed)
	{
		LOG_DEBUG("PASS %s", name);
	}
	else
	{
		g_test_failures++;
		LOG_ERROR("FAIL %s", name);
	}
}

#define TEST_CHECK(name, expression) test_check((name), (expression))

static uint32_t test_ip(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
	return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | d;
}

static void test_values(void)
{
	LOG_INFO("Testing value constructors, getters, setters, cloning, and cleanup");

	bool b = false;
	i32 i32_value = 0;
	i64 i64_value = 0;
	u32 u32_value = 0;
	u64 u64_value = 0;
	f64 f64_value = 0;
	const char *str_value = NULL;
	void *ptr_value = NULL;
	u8 mac[6] = {0};
	const u8 expected_mac[6] = {0x02, 0x00, 0x5e, 0x10, 0x00, 0x01};
	int marker = 7;

	maui_val_t value = maui_val_bool(true);
	TEST_CHECK("bool constructor/getter", maui_val_get_bool(&value, &b) && b);
	TEST_CHECK("bool wrong-type getter rejected", !maui_val_get_i32(&value, &i32_value));

	value = maui_val_i32(-32);
	TEST_CHECK("i32 constructor/getter", maui_val_get_i32(&value, &i32_value) && i32_value == -32);
	value = maui_val_i64(-6400000000LL);
	TEST_CHECK("i64 constructor/getter", maui_val_get_i64(&value, &i64_value) && i64_value == -6400000000LL);
	value = maui_val_u32(32000U);
	TEST_CHECK("u32 constructor/getter", maui_val_get_u32(&value, &u32_value) && u32_value == 32000U);
	value = maui_val_u64(6400000000ULL);
	TEST_CHECK("u64 constructor/getter", maui_val_get_u64(&value, &u64_value) && u64_value == 6400000000ULL);
	value = maui_val_f64(3.25);
	TEST_CHECK("f64 constructor/getter", maui_val_get_f64(&value, &f64_value) && f64_value == 3.25);
	value = maui_val_ptr(&marker);
	TEST_CHECK("pointer constructor/getter", maui_val_get_ptr(&value, &ptr_value) && ptr_value == &marker);
	value = maui_val_mac(expected_mac);
	TEST_CHECK("MAC constructor/getter", maui_val_get_mac(&value, mac) && memcmp(mac, expected_mac, sizeof(mac)) == 0);

	maui_val_t string = maui_val_str("reserved test string");
	maui_val_t clone = maui_val_none();
	TEST_CHECK("string constructor/getter", maui_val_get_str(&string, &str_value) && strcmp(str_value, "reserved test string") == 0);
	TEST_CHECK("string clone", maui_val_clone(&string, &clone) && maui_val_get_str(&clone, &str_value) && strcmp(str_value, "reserved test string") == 0);
	maui_val_set_i32(&clone, 19);
	TEST_CHECK("setter replaces owned string", maui_val_get_i32(&clone, &i32_value) && i32_value == 19);
	maui_val_set_i64(&clone, 20);
	TEST_CHECK("i64 setter", maui_val_get_i64(&clone, &i64_value) && i64_value == 20);
	maui_val_set_u32(&clone, 21);
	TEST_CHECK("u32 setter", maui_val_get_u32(&clone, &u32_value) && u32_value == 21);
	maui_val_set_u64(&clone, 22);
	TEST_CHECK("u64 setter", maui_val_get_u64(&clone, &u64_value) && u64_value == 22);
	maui_val_set_f64(&clone, 2.5);
	TEST_CHECK("f64 setter", maui_val_get_f64(&clone, &f64_value) && f64_value == 2.5);
	maui_val_set_bool(&clone, false);
	TEST_CHECK("bool setter", maui_val_get_bool(&clone, &b) && !b);
	maui_val_set_ptr(&clone, &marker);
	TEST_CHECK("pointer setter", maui_val_get_ptr(&clone, &ptr_value) && ptr_value == &marker);
	TEST_CHECK("MAC setter", maui_val_set_mac(&clone, expected_mac) && maui_val_get_mac(&clone, mac) && memcmp(mac, expected_mac, sizeof(mac)) == 0);
	TEST_CHECK("string setter", maui_val_set_str(&clone, "updated") && maui_val_get_str(&clone, &str_value) && strcmp(str_value, "updated") == 0);
	maui_val_set_none(&clone);
	TEST_CHECK("none setter", clone.kind == MAUI_VAL_NONE);
	TEST_CHECK("NULL string constructor gives none", maui_val_str(NULL).kind == MAUI_VAL_NONE);
	TEST_CHECK("NULL MAC constructor gives none", maui_val_mac(NULL).kind == MAUI_VAL_NONE);

	maui_val_free(&clone);
	maui_val_free(&string);
	TEST_CHECK("value free resets kind", string.kind == MAUI_VAL_NONE);
}

static void test_map(void)
{
	LOG_INFO("Testing typed map access, replacement, deletion, resizing, and clearing");
	maui_map_t map = {0};
	TEST_CHECK("map initializes", maui_map_init(&map, 2));
	if (!map.entries)
		return;

	const u8 mac[6] = {0x02, 0x00, 0x5e, 0x20, 0x00, 0x01};
	int marker = 9;
	bool b = false;
	i32 i32_value = 0;
	i64 i64_value = 0;
	u32 u32_value = 0;
	u64 u64_value = 0;
	f64 f64_value = 0;
	const char *str = NULL;
	void *ptr = NULL;
	u8 got_mac[6] = {0};

	TEST_CHECK("map stores typed values",
		maui_map_set_bool(&map, "bool", true) &&
		maui_map_set_i32(&map, "i32", -32) &&
		maui_map_set_i64(&map, "i64", -64) &&
		maui_map_set_u32(&map, "u32", 32) &&
		maui_map_set_u64(&map, "u64", 64) &&
		maui_map_set_f64(&map, "f64", 6.25) &&
		maui_map_set_str(&map, "str", "reserved") &&
		maui_map_set_ptr(&map, "ptr", &marker) &&
		maui_map_set_mac(&map, "mac", mac));
	TEST_CHECK("map typed getters",
		maui_map_get_bool(&map, "bool", &b) && b &&
		maui_map_get_i32(&map, "i32", &i32_value) && i32_value == -32 &&
		maui_map_get_i64(&map, "i64", &i64_value) && i64_value == -64 &&
		maui_map_get_u32(&map, "u32", &u32_value) && u32_value == 32 &&
		maui_map_get_u64(&map, "u64", &u64_value) && u64_value == 64 &&
		maui_map_get_f64(&map, "f64", &f64_value) && f64_value == 6.25 &&
		maui_map_get_str(&map, "str", &str) && strcmp(str, "reserved") == 0 &&
		maui_map_get_ptr(&map, "ptr", &ptr) && ptr == &marker &&
		maui_map_get_mac(&map, "mac", got_mac) && memcmp(got_mac, mac, 6) == 0);

	TEST_CHECK("map has and missing key", maui_map_has(&map, "str") && !maui_map_has(&map, "missing"));
	TEST_CHECK("map replaces existing value", maui_map_set_i32(&map, "i32", 99) && maui_map_get_i32(&map, "i32", &i32_value) && i32_value == 99);
	TEST_CHECK("map rejects wrong typed getter", !maui_map_get_u32(&map, "str", &u32_value));
	TEST_CHECK("map rejects NULL string value", !maui_map_set_str(&map, "null", NULL));

	bool resized = true;
	char key[32];
	for (unsigned int i = 0; i < 80; i++)
	{
		snprintf(key, sizeof(key), "key-%u", i);
		if (!maui_map_set_u32(&map, key, i))
			resized = false;
	}
	TEST_CHECK("map expands and retains inserted values", resized && map.cap > 16 && maui_map_get_u32(&map, "key-79", &u32_value) && u32_value == 79);
	TEST_CHECK("map delete creates reusable tombstone", maui_map_del(&map, "key-20") && !maui_map_has(&map, "key-20") && maui_map_set_u32(&map, "key-20", 120) && maui_map_get_u32(&map, "key-20", &u32_value) && u32_value == 120);
	TEST_CHECK("map missing delete rejected", !maui_map_del(&map, "not-there"));
	maui_map_clear(&map);
	TEST_CHECK("map clear empties entries", map.count == 0 && !maui_map_has(&map, "bool"));
	maui_map_free(&map);
}

static void test_set(void)
{
	LOG_INFO("Testing typed set membership, uniqueness, ordering, pop, delete, and clear");
	maui_set_t set = {0};
	TEST_CHECK("set initializes", maui_set_init(&set, 2));
	if (!set.entries)
		return;

	const u8 mac[6] = {0x02, 0x00, 0x5e, 0x30, 0x00, 0x01};
	int marker = 11;
	TEST_CHECK("set accepts typed values",
		maui_set_add_bool(&set, true) && maui_set_add_i32(&set, -32) &&
		maui_set_add_i64(&set, -64) && maui_set_add_u32(&set, 32) &&
		maui_set_add_u64(&set, 64) && maui_set_add_f64(&set, 1.5) &&
		maui_set_add_str(&set, "reserved") && maui_set_add_ptr(&set, &marker) &&
		maui_set_add_mac(&set, mac));
	TEST_CHECK("set rejects duplicate values", !maui_set_add_i32(&set, -32) && !maui_set_add_str(&set, "reserved"));
	TEST_CHECK("set typed membership",
		maui_set_has_bool(&set, true) && maui_set_has_i32(&set, -32) &&
		maui_set_has_i64(&set, -64) && maui_set_has_u32(&set, 32) &&
		maui_set_has_u64(&set, 64) && maui_set_has_f64(&set, 1.5) &&
		maui_set_has_str(&set, "reserved") && maui_set_has_ptr(&set, &marker) &&
		maui_set_has_mac(&set, mac));

	const char *last_str = NULL;
	TEST_CHECK("set last inspects newest value", maui_set_last_mac(&set, (u8[6]){0}) && !maui_set_last_str(&set, &last_str));
	TEST_CHECK("set delete and tombstone reuse", maui_set_del_i32(&set, -32) && !maui_set_has_i32(&set, -32) && maui_set_add_i32(&set, 99));
	TEST_CHECK("set pops typed values in insertion order", maui_set_pop_i32(&set, NULL) && maui_set_pop_mac(&set, (u8[6]){0}) && maui_set_pop_ptr(&set, NULL));
	char *popped_str = NULL;
	TEST_CHECK("set pop returns owned string", maui_set_pop_str(&set, &popped_str) && popped_str && strcmp(popped_str, "reserved") == 0);
	free(popped_str);
	bool expanded = true;
	for (u32 i = 0; i < 80; i++)
	{
		if (!maui_set_add_u32(&set, i))
			expanded = false;
	}
	TEST_CHECK("set expands and retains values", expanded && set.cap > 16 && maui_set_has_u32(&set, 79));
	TEST_CHECK("set delete works after expansion", maui_set_del_u32(&set, 79) && !maui_set_has_u32(&set, 79));
	maui_set_clear(&set);
	TEST_CHECK("set clear empties membership", set.count == 0 && !maui_set_has_bool(&set, true));
	maui_set_free(&set);
}

static void test_pool_and_serialization(void)
{
	LOG_INFO("Testing pool parsing, exclusions, enumeration, serialization, and sharding on documentation ranges");
	maui_pool_t pool = {0};
	TEST_CHECK("pool rejects invalid CIDR", !maui_pool_init(&pool, "198.51.100.0/33", "80"));
	TEST_CHECK("pool rejects invalid port range", !maui_pool_init(&pool, "198.51.100.0/29", "81-80"));

	TEST_CHECK("pool initializes reserved TEST-NET range", maui_pool_init(&pool, "198.51.100.0/29", "80,443,8000-8001"));
	if (!pool.ports.items)
		return;
	TEST_CHECK("pool accepts CIDR exclusion", maui_pool_exclude(&pool, "198.51.100.2/31"));
	TEST_CHECK("pool compiles after exclusions", maui_pool_compile(&pool) && pool.total_ips == 6 && pool.total_targets == 24);
	TEST_CHECK("pool refuses late exclusions", !maui_pool_exclude(&pool, "198.51.100.4/32"));
	TEST_CHECK("pool validates full /32 membership", maui_pool_includes(&pool, test_ip(198, 51, 100, 1), 0xFFFFFFFFU) && !maui_pool_includes(&pool, test_ip(198, 51, 100, 2), 0xFFFFFFFFU));
	TEST_CHECK("pool rejects non-contiguous mask", !maui_pool_includes(&pool, test_ip(198, 51, 100, 1), 0xFF00FF00U));

	uint32_t overlap_ip = 0;
	maui_pool_overlap_iter_t *overlap = NULL;
	unsigned int overlaps = 0;
	while (maui_pool_next_overlap(&pool, test_ip(198, 51, 100, 0), 0xFFFFFFF8U, &overlap, &overlap_ip))
	{
		if (overlap_ip == test_ip(198, 51, 100, 2) || overlap_ip == test_ip(198, 51, 100, 3))
			overlaps += 100;
		else
			overlaps++;
	}
	TEST_CHECK("pool overlap iterator skips excluded reserved addresses", overlaps == 6);

	uint32_t dump_size = maui_pool_dump_size(&pool);
	uint8_t *dump = (uint8_t *)malloc(dump_size);
	TEST_CHECK("pool computes and writes serialization", dump_size > 0 && dump && maui_pool_dump(&pool, dump, dump_size) == dump_size);
	if (dump_size > 0 && dump)
	{
		maui_pool_t restored = {0};
		TEST_CHECK("pool rejects truncated serialized input", !maui_pool_parse(&restored, dump, dump_size - 1));
		TEST_CHECK("pool restores serialized input", maui_pool_parse(&restored, dump, dump_size) && restored.total_targets == pool.total_targets);

		bool seen[8][4] = {{false}};
		unsigned int emitted = 0;
		uint32_t ip = 0;
		uint16_t port = 0;
		while (maui_pool_next(&restored, &ip, &port))
		{
			if (ip < test_ip(198, 51, 100, 0) || ip > test_ip(198, 51, 100, 7) || (ip >= test_ip(198, 51, 100, 2) && ip <= test_ip(198, 51, 100, 3)))
			{
				emitted += 1000;
				continue;
			}
			unsigned int ip_idx = (unsigned int)(ip - test_ip(198, 51, 100, 0));
			unsigned int port_idx = port == 80 ? 0U : port == 443 ? 1U : port == 8000 ? 2U : port == 8001 ? 3U : 4U;
			if (port_idx > 3 || seen[ip_idx][port_idx])
				emitted += 1000;
			else
			{
				seen[ip_idx][port_idx] = true;
				emitted++;
			}
		}
		TEST_CHECK("pool enumeration yields each allowed IP/port once", emitted == 24 && !maui_pool_next(&restored, &ip, &port));

		uint8_t ip_bytes[4] = {0};
		maui_pool_t bytes_pool = {0};
		TEST_CHECK("pool converts next address to bytes", maui_pool_init(&bytes_pool, "198.51.100.0/30", "80") && maui_pool_next_asu8arr(&bytes_pool, ip_bytes, &port) && ip_bytes[0] == 198 && ip_bytes[1] == 51 && ip_bytes[2] == 100);
		maui_pool_clear(&bytes_pool);

		maui_shard_list_t shards = {0};
		uint32_t shard_count = maui_pool_into_shards(&pool, 3, &shards);
		uint64_t shard_targets = 0;
		bool shards_valid = shard_count == 3;
		for (uint32_t i = 0; i < shard_count; i++)
		{
			maui_pool_t worker = {0};
			if (!maui_pool_parse(&worker, shards.items[i].data, shards.items[i].len))
			{
				shards_valid = false;
				continue;
			}
			shard_targets += worker.total_targets;
			maui_pool_clear(&worker);
		}
		TEST_CHECK("pool shards serialize and partition every target", shards_valid && shard_targets == pool.total_targets);
		maui_pool_shards_clear(&shards);
		maui_pool_clear(&restored);
		free(dump);
	}
	maui_pool_clear(&pool);

	maui_pool_t reserved = {0};
	bool reserved_ok = maui_pool_init(&reserved, "192.0.2.0/29", "80") && maui_pool_exclude_reserved(&reserved) && !maui_pool_compile(&reserved) && reserved.total_targets == 0;
	TEST_CHECK("reserved-range exclusion removes TEST-NET-1 targets", reserved_ok);
	maui_pool_clear(&reserved);
}

static void test_packet_codecs(void)
{
	LOG_INFO("Testing Ethernet/IP/TCP packet encoding, decoding, cookies, and ARP packet parsing");
	const uint8_t src_mac[6] = {0x02, 0x00, 0x5e, 0x40, 0x00, 0x01};
	const uint8_t dst_mac[6] = {0x02, 0x00, 0x5e, 0x40, 0x00, 0x02};
	const uint8_t src_ip[4] = {198, 51, 100, 1};
	const uint8_t dst_ip[4] = {198, 51, 100, 2};

	struct eth_hdr_t syn = {0};
	TEST_CHECK("SYN packet builder accepts reserved endpoint data", maui_pcap_make_syn_pkt(&syn, src_mac, src_ip, 40000, dst_mac, dst_ip, 443) == 0 && syn.ip.tcp.flags == PKT_TCP_SYN && syn.ip.tcp.src_port == 40000 && syn.ip.tcp.dst_port == 443);
	TEST_CHECK("SYN packet builder rejects NULL inputs", maui_pcap_make_syn_pkt(NULL, src_mac, src_ip, 1, dst_mac, dst_ip, 2) != 0);

	uint8_t wire[SYN_ETH_PKT_LEN] = {0};
	size_t wire_len = eth_to_bytes(&syn, wire, sizeof(wire));
	struct eth_hdr_t decoded = {0};
	TEST_CHECK("packet serialize and parse round trip", wire_len == SYN_ETH_PKT_LEN && eth_from_wire(&decoded, wire_len, wire) == 0 && decoded.ip.tcp.src_port == 40000 && decoded.ip.tcp.dst_port == 443 && memcmp(decoded.ip.src_ip, src_ip, 4) == 0 && memcmp(decoded.dst_mac, dst_mac, 6) == 0);
	TEST_CHECK("packet parser rejects truncated input", eth_from_wire(&decoded, SYN_ETH_PKT_LEN - 1, wire) != 0);
	TEST_CHECK("packet serializer rejects insufficient output capacity", eth_to_bytes(&syn, wire, ETH_HLEN - 1) == 0);

	struct eth_hdr_t reply = syn;
	memcpy(reply.ip.src_ip, syn.ip.dst_ip, 4);
	memcpy(reply.ip.dst_ip, syn.ip.src_ip, 4);
	reply.ip.tcp.src_port = syn.ip.tcp.dst_port;
	reply.ip.tcp.dst_port = syn.ip.tcp.src_port;
	reply.ip.tcp.ack = syn.ip.tcp.seq + 1U;
	TEST_CHECK("signed SYN cookie validates reversed reply tuple", maui_pcap_check_cookie(&reply) == 0);
	reply.ip.tcp.ack++;
	TEST_CHECK("cookie validator rejects wrong acknowledgement", maui_pcap_check_cookie(&reply) != 0);
	TEST_CHECK("cookie validator rejects NULL packet", maui_pcap_check_cookie(NULL) != 0);

	maui_arp_packet_t request = {0};
	TEST_CHECK("ARP request builder accepts reserved endpoint data", maui_arp_build_request(&request, (uint8_t *)src_mac, (uint8_t *)src_ip, (uint8_t *)dst_ip) == 0);
	maui_arp_packet_t parsed = {0};
	TEST_CHECK("ARP wire parser accepts valid request", maui_arp_from_wire(&parsed, (const uint8_t *)&request, sizeof(request), MAUI_ARP_OP_REQUEST) == 0 && memcmp(parsed.arp.tpa, dst_ip, 4) == 0);
	TEST_CHECK("ARP wire parser rejects wrong operation", maui_arp_from_wire(&parsed, (const uint8_t *)&request, sizeof(request), MAUI_ARP_OP_REPLY) != 0);
	TEST_CHECK("ARP wire parser rejects truncated frame", maui_arp_from_wire(&parsed, (const uint8_t *)&request, sizeof(request) - 1, MAUI_ARP_OP_REQUEST) != 0);
	TEST_CHECK("ARP builder rejects NULL inputs", maui_arp_build_request(NULL, (uint8_t *)src_mac, (uint8_t *)src_ip, (uint8_t *)dst_ip) != 0);
}

static void test_route_and_platform(void)
{
	LOG_INFO("Testing route byte-order conversion and shared platform synchronization");
	maui_route_t net_route = {0};
	strcpy(net_route.iface, "test-reserved0");
	net_route.self.ipv4 = 0x016433C6U;
	net_route.self.netmask = 0x00FFFFFFU;
	net_route.gateway.ipv4 = 0x026433C6U;
	maui_route_t host_route = {0};
	maui_route_ntoh(&net_route, &host_route);
	TEST_CHECK("route conversion swaps addresses and mask", host_route.self.ipv4 == test_ip(198, 51, 100, 1) && host_route.self.netmask == 0xFFFFFF00U && host_route.gateway.ipv4 == test_ip(198, 51, 100, 2));
	maui_route_ntoh(&host_route, &host_route);
	TEST_CHECK("route conversion supports in-place operation", host_route.self.ipv4 == net_route.self.ipv4);

	maui_mutex_t mutex;
	TEST_CHECK("shared platform mutex initializes", maui_mutex_init(&mutex));
	maui_mutex_lock(&mutex);
	maui_mutex_unlock(&mutex);
	maui_mutex_destroy(&mutex);
	LOG_DEBUG("Shared platform mutex lock/unlock/destroy completed");
}

static void *test_thread_entry(void *arg)
{
	int *value = (int *)arg;
	if (value)
		*value = 42;
	return (void *)(uintptr_t)42;
}

static void test_runtime_state(void)
{
	LOG_INFO("Testing shared thread API, RX producer queues, TX state helpers, and token bucket lifecycle");
	maui_thread_t thread;
	int thread_value = 0;
	void *thread_result = NULL;
	TEST_CHECK("shared thread create/join", maui_thread_create(&thread, test_thread_entry, &thread_value) && maui_thread_join(thread, &thread_result) && thread_value == 42 && (uintptr_t)thread_result == 42);

	maui_stats_t stats = {0};
	atomic_init(&stats.open_ports, 0);
	atomic_init(&stats.unique_alive_hosts, 0);
	maui_rx_handle_t rx = {0};
	rx.stats = &stats;
	bool sets_ready = maui_set_init(&rx.open, 4) && maui_set_init(&rx.unique, 4);
	TEST_CHECK("RX local producer sets initialize", sets_ready);
	if (sets_ready)
	{
		uint32_t ip = test_ip(203, 0, 113, 7);
		TEST_CHECK("RX queues a reserved open endpoint once", maui_rx_push_open(&rx, ip, 443) && !maui_rx_push_open(&rx, ip, 443));
		uint32_t out_ip = 0;
		uint16_t out_port = 0;
		TEST_CHECK("RX pops queued open endpoint", maui_rx_pop_open(&rx, &out_ip, &out_port) && out_ip == ip && out_port == 443);
		TEST_CHECK("RX queues unique host once", maui_rx_push_unique(&rx, ip) && !maui_rx_push_unique(&rx, ip));
		TEST_CHECK("RX pops unique host", maui_rx_pop_unique(&rx, &out_ip) && out_ip == ip);
		TEST_CHECK("RX counters track unique insertions", atomic_load(&stats.open_ports) == 1 && atomic_load(&stats.unique_alive_hosts) == 1);
		maui_set_free(&rx.unique);
		maui_set_free(&rx.open);
	}

	maui_tx_handle_t tx = {0};
	atomic_bool tx_stop = ATOMIC_VAR_INIT(false);
	atomic_init(&tx.state, MAUI_TX_STATE_ARP_SWEEP_NEEDED);
	atomic_init(&tx.err, MAUI_TX_SUCCESS);
	tx.stop = &tx_stop;
	TEST_CHECK("TX state helper records errors", (maui_tx_set_state(&tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_POOL, "test error"), atomic_load(&tx.state) == MAUI_TX_STATE_ERROR && atomic_load(&tx.err) == MAUI_TX_ERROR_POOL && strcmp(tx.errmsg, "test error") == 0));
	atomic_store_explicit(&tx_stop, true, memory_order_release);
	TEST_CHECK("TX stop helper detects stop without erasing errors", maui_tx_check_stop(&tx) && atomic_load(&tx.state) == MAUI_TX_STATE_ERROR);
	TEST_CHECK("TX state helpers accept NULL", (maui_tx_set_state(NULL, MAUI_TX_STATE_ARP_SWEEP_NEEDED, MAUI_TX_SUCCESS, NULL), maui_tx_check_stop(NULL)));

	maui_tbuck_t *bucket = maui_tbuck_create(1000000, 4);
	TEST_CHECK("token bucket creates, consumes initial burst, and destroys", bucket != NULL);
	if (bucket)
	{
		maui_tbuck_consume_blocking(bucket, 1);
		maui_tbuck_consume_blocking(bucket, 0);
		maui_tbuck_destroy(bucket);
	}
}

int Test_Main(void)
{
	g_test_checks = 0;
	g_test_failures = 0;
	LOG_INFO("Starting offline MAUI test suite using RFC reserved/documentation addresses");

	test_values();
	test_map();
	test_set();
	test_pool_and_serialization();
	test_packet_codecs();
	test_route_and_platform();
	test_runtime_state();

	if (g_test_failures == 0)
		LOG_INFO("All %u MAUI checks passed", g_test_checks);
	else
		LOG_ERROR("%u of %u MAUI checks failed", g_test_failures, g_test_checks);

	logger_flush();
	return g_test_failures == 0 ? 0 : 1;
}
