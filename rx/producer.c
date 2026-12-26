#include "rx.h"
#include "../stats.h"

static inline uint64_t maui_rx_pack_portip(uint32_t addr, uint16_t port)
{
	return ((uint64_t)addr << 32) | (uint64_t)port;
}

static inline void maui_rx_unpack_portip(uint64_t portip, uint32_t *addr, uint16_t *port)
{
	if (addr)
	{
		*addr = (uint32_t)(portip >> 32);
	}

	if (port)
	{
		*port = (uint16_t)(portip & 0xFFFF);
	}
}

bool maui_rx_push_open(maui_rx_handle_t *rx, uint32_t addr, uint16_t port)
{
	if (!rx)
	{
		return false;
	}

	uint64_t portip = maui_rx_pack_portip(addr, port);
	if (maui_set_add_u64(&rx->open, portip))
	{
		atomic_fetch_add_explicit(&rx->stats->open_ports, 1, memory_order_relaxed);
		return true;
	}

	return false;
}

bool maui_rx_pop_open(maui_rx_handle_t *rx, uint32_t *addr, uint16_t *port)
{
	if (!rx)
	{
		return false;
	}

	uint64_t portip = 0;
	if (!maui_set_pop_u64(&rx->open, &portip))
	{
		return false;
	}

	maui_rx_unpack_portip(portip, addr, port);
	return true;
}

bool maui_rx_push_unique(maui_rx_handle_t *rx, uint32_t addr)
{
	if (!rx)
	{
		return false;
	}

	if (maui_set_add_u32(&rx->unique, addr))
	{
		atomic_fetch_add_explicit(&rx->stats->unique_alive_hosts, 1, memory_order_relaxed);
		return true;
	}

	return false;
}

bool maui_rx_pop_unique(maui_rx_handle_t *rx, uint32_t *addr)
{
	if (!rx)
	{
		return false;
	}

	return maui_set_pop_u32(&rx->unique, addr);
}
