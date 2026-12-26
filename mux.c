#include "mux.h"

#include <inttypes.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include "log.h"

static atomic_bool s_stop = ATOMIC_VAR_INIT(false);

static void maui_mux_default_sig_handler(int sig)
{
	LOG_WARN("Received signal %d, stopping mux...", sig);
	atomic_store_explicit(&s_stop, true, memory_order_release);
}

static int maui_mux_add_default_sigcb(void)
{
	if (signal(SIGINT, maui_mux_default_sig_handler) == SIG_ERR)
	{
		LOG_ERROR("Failed to register SIGINT handler");
		return -1;
	}

	if (signal(SIGTERM, maui_mux_default_sig_handler) == SIG_ERR)
	{
		LOG_ERROR("Failed to register SIGTERM handler");
		return -1;
	}

	LOG_DEBUG("Registered default signal callbacks (SIGINT, SIGTERM) for mux");
	return 0;
}

int maui_mux_start(maui_mux_t *mux)
{
	if (!mux || !mux->pool || mux->sport == 0 || mux->pcap_batch == 0)
	{
		LOG_ERROR("Cannot start mux: required field is null or zero");
		return -1;
	}

	memset(&mux->stats, 0, sizeof(mux->stats));
	memset(&mux->tx, 0, sizeof(mux->tx));
	memset(&mux->rx, 0, sizeof(mux->rx));

	atomic_store_explicit(&s_stop, false, memory_order_release);

	if (maui_mux_add_default_sigcb() != 0)
	{
		return -1;
	}

	if (!maui_mutex_init(&mux->mux_lock))
	{
		LOG_ERROR("Failed to initialize mux mutex");
		return -1;
	}

	maui_rx_error_t rx_err = maui_rx_init(
		&mux->rx,
		&mux->route,
		mux->sport,
		&mux->stats,
		&s_stop,
		mux->on_recv,
		mux->on_recv_ud
	);
	if (rx_err != MAUI_RX_SUCCESS)
	{
		LOG_ERROR("Failed to initialize RX handle (%d)", rx_err);
		maui_mutex_destroy(&mux->mux_lock);
		return (int)rx_err;
	}

	maui_tx_error_t tx_err = maui_tx_init(
		&mux->tx,
		&mux->route,
		mux->sport,
		(uint32_t)mux->pcap_batch,
		mux->rate_pps,
		mux->pool,
		&mux->stats,
		&s_stop,
		mux->on_sent,
		mux->on_sent_ud
	);
	if (tx_err != MAUI_TX_SUCCESS)
	{
		LOG_ERROR("Failed to initialize TX handle (%d)", tx_err);
		maui_rx_close(&mux->rx);
		maui_mutex_destroy(&mux->mux_lock);
		return (int)tx_err;
	}

	rx_err = maui_rx_start(&mux->rx);
	if (rx_err != MAUI_RX_SUCCESS)
	{
		LOG_ERROR("Failed to start RX worker (%d)", rx_err);
		maui_tx_close(&mux->tx);
		maui_rx_close(&mux->rx);
		maui_mutex_destroy(&mux->mux_lock);
		return (int)rx_err;
	}

	tx_err = maui_tx_start(&mux->tx);
	if (tx_err != MAUI_TX_SUCCESS)
	{
		LOG_ERROR("Failed to start TX worker (%d)", tx_err);
		maui_rx_stop(&mux->rx);
		maui_rx_wait(&mux->rx);
		maui_tx_close(&mux->tx);
		maui_rx_close(&mux->rx);
		maui_mutex_destroy(&mux->mux_lock);
		return (int)tx_err;
	}

	LOG_DEBUG("Mux started on interface %s (sport %" PRIu16 ")", mux->route.iface, mux->sport);
	return 0;
}

void maui_mux_stop(maui_mux_t *mux)
{
	if (!mux)
	{
		return;
	}

	atomic_store_explicit(&s_stop, true, memory_order_release);
	maui_tx_stop(&mux->tx);
	maui_rx_stop(&mux->rx);
}

int maui_mux_wait_tx(maui_mux_t *mux)
{
	if (!mux)
	{
		return -1;
	}

	return (int)maui_tx_wait(&mux->tx);
}

int maui_mux_wait_rx(maui_mux_t *mux)
{
	if (!mux)
	{
		return -1;
	}

	return (int)maui_rx_wait(&mux->rx);
}

void maui_mux_close(maui_mux_t *mux)
{
	if (!mux)
	{
		return;
	}

	maui_tx_close(&mux->tx);
	maui_rx_close(&mux->rx);
	maui_mutex_destroy(&mux->mux_lock);
}
