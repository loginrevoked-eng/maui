#include "rx.h"

#include <inttypes.h>
#include <string.h>
#include "log.h"

#define MAUI_RX_INITIAL_SET_CAP 1024

void maui_rx_set_state(maui_rx_handle_t *rx, maui_rx_state_t state, maui_rx_error_t err)
{
	if (err != MAUI_RX_SUCCESS)
	{
		atomic_store_explicit(&rx->err, err, memory_order_release);
	}

	atomic_store_explicit(&rx->state, state, memory_order_release);
}

bool maui_rx_check_stop(maui_rx_handle_t *rx)
{
	if (rx && rx->stop && atomic_load_explicit(rx->stop, memory_order_acquire))
	{
		maui_rx_set_state(rx, MAUI_RX_STATE_INTERRUPTED, MAUI_RX_SUCCESS);
		return true;
	}

	return false;
}

maui_rx_error_t maui_rx_init(
	maui_rx_handle_t   *rx,
	const maui_route_t *route,
	uint16_t            sport,
	maui_stats_t       *stats,
	atomic_bool        *stop,
	maui_rx_callback_t  on_recv,
	void               *on_recv_ud)
{
	LOG_TRACE("Initializing RX handle on source port %" PRIu16, sport);

	if (!rx || !route || !stats || !stop || sport == 0)
	{
		LOG_ERROR("Cannot initialize RX handle: required argument is null or zero");
		return MAUI_RX_ERROR_INVALID_ARG;
	}

	memset(rx, 0, sizeof(*rx));

	rx->route      = *route;
	rx->sport      = sport;
	rx->stats      = stats;
	rx->stop       = stop;
	rx->on_recv    = on_recv;
	rx->on_recv_ud = on_recv_ud;

	atomic_init(&rx->state, MAUI_RX_STATE_READY);
	atomic_init(&rx->err, MAUI_RX_SUCCESS);

	LOG_TRACE("Creating RX mutex");
	if (!maui_mutex_init(&rx->rx_lock))
	{
		LOG_ERROR("Failed to create RX mutex during initialization");
		return MAUI_RX_ERROR_MUTEX_INIT;
	}

	LOG_TRACE("Initializing open endpoint set");
	if (!maui_set_init(&rx->open, MAUI_RX_INITIAL_SET_CAP))
	{
		LOG_ERROR("Failed to initialize open endpoint set");
		maui_mutex_destroy(&rx->rx_lock);
		return MAUI_RX_ERROR_SET_INIT;
	}

	LOG_TRACE("Initializing unique hosts set");
	if (!maui_set_init(&rx->unique, MAUI_RX_INITIAL_SET_CAP))
	{
		LOG_ERROR("Failed to initialize unique hosts set");
		maui_set_free(&rx->open);
		maui_mutex_destroy(&rx->rx_lock);
		return MAUI_RX_ERROR_SET_INIT;
	}

	LOG_TRACE("Opening pcap handle on source port %" PRIu16, rx->sport);
	rx->pcap = maui_pcap_open(&rx->route, rx->sport, 1);
	if (!rx->pcap)
	{
		LOG_ERROR("Failed to open pcap handle on interface %s", rx->route.iface);
		maui_set_free(&rx->unique);
		maui_set_free(&rx->open);
		maui_mutex_destroy(&rx->rx_lock);
		return MAUI_RX_ERROR_PCAP_OPEN;
	}

	LOG_DEBUG("Finished initializing RX handle successfully");
	return MAUI_RX_SUCCESS;
}

maui_rx_error_t maui_rx_start(maui_rx_handle_t *rx)
{
	if (!rx)
	{
		return MAUI_RX_ERROR_INVALID_ARG;
	}

	LOG_TRACE("Spawning RX worker thread");
	if (!maui_thread_create(&rx->thread, maui_rx_worker, rx))
	{
		LOG_ERROR("Failed to create RX worker thread");
		maui_rx_set_state(rx, MAUI_RX_STATE_ERROR, MAUI_RX_ERROR_THREAD_CREATE);
		return MAUI_RX_ERROR_THREAD_CREATE;
	}

	return MAUI_RX_SUCCESS;
}

maui_rx_error_t maui_rx_stop(maui_rx_handle_t *rx)
{
	if (!rx || !rx->stop)
	{
		return MAUI_RX_ERROR_INVALID_ARG;
	}

	LOG_TRACE("Signaling RX worker thread to stop");
	atomic_store_explicit(rx->stop, true, memory_order_release);
	return MAUI_RX_SUCCESS;
}

maui_rx_error_t maui_rx_wait(maui_rx_handle_t *rx)
{
	if (!rx)
	{
		return MAUI_RX_ERROR_INVALID_ARG;
	}

	LOG_TRACE("Waiting for RX worker thread to finish");
	if (!maui_thread_join(rx->thread, NULL))
	{
		LOG_ERROR("Failed to join RX worker thread");
		maui_rx_set_state(rx, MAUI_RX_STATE_ERROR, MAUI_RX_ERROR_THREAD_JOIN);
		return MAUI_RX_ERROR_THREAD_JOIN;
	}

	return (maui_rx_error_t)atomic_load_explicit(&rx->err, memory_order_acquire);
}

maui_rx_error_t maui_rx_close(maui_rx_handle_t *rx)
{
	if (!rx)
	{
		return MAUI_RX_ERROR_INVALID_ARG;
	}

	LOG_TRACE("Closing RX handle");

	if (rx->pcap)
	{
		maui_pcap_close(rx->pcap);
		rx->pcap = NULL;
	}

	maui_set_free(&rx->unique);
	maui_set_free(&rx->open);
	maui_mutex_destroy(&rx->rx_lock);
	LOG_DEBUG("Closed RX handle");
	return MAUI_RX_SUCCESS;
}
