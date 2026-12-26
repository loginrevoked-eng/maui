#include "tx.h"
#include "log.h"

#include <stddef.h>

static void *tx_worker_entry(void *arg)
{
	(void)maui_tx_worker(arg);
	return NULL;
}

void maui_tx_set_state(maui_tx_handle_t *tx, maui_tx_state_t state, maui_tx_error_t err, const char *errmsg)
{
	if (!tx)
	{
		return;
	}

	if (err != MAUI_TX_SUCCESS)
	{
		tx->errmsg = errmsg;
		atomic_store_explicit(&tx->err, err, memory_order_release);
	}
	else if (errmsg)
	{
		tx->errmsg = errmsg;
	}

	atomic_store_explicit(&tx->state, state, memory_order_release);
}

bool maui_tx_check_stop(maui_tx_handle_t *tx)
{
	if (!tx || !tx->stop)
	{
		return true;
	}

	if (atomic_load_explicit(tx->stop, memory_order_acquire))
	{
		maui_tx_state_t cur = (maui_tx_state_t)atomic_load_explicit(&tx->state, memory_order_acquire);
		if (cur != MAUI_TX_STATE_ERROR)
		{
			maui_tx_set_state(tx, MAUI_TX_STATE_INTERRUPTED, MAUI_TX_SUCCESS, NULL);
		}
		return true;
	}

	return false;
}


maui_tx_error_t maui_tx_start(maui_tx_handle_t *tx)
{
	if (!tx)
	{
		return MAUI_TX_ERROR_INVALID_ARG;
	}

	LOG_TRACE("Spawning TX worker thread");
	if (!maui_thread_create(&tx->thread, tx_worker_entry, tx))
	{
		LOG_ERROR("Failed to create TX worker thread");
		maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_THREAD_CREATE, "Failed to create TX worker thread");
		return MAUI_TX_ERROR_THREAD_CREATE;
	}

	return MAUI_TX_SUCCESS;
}

maui_tx_error_t maui_tx_stop(maui_tx_handle_t *tx)
{
	if (!tx || !tx->stop)
	{
		return MAUI_TX_ERROR_INVALID_ARG;
	}

	LOG_TRACE("Signaling TX worker thread to stop");
	atomic_store_explicit(tx->stop, true, memory_order_release);
	return MAUI_TX_SUCCESS;
}


maui_tx_error_t maui_tx_wait(maui_tx_handle_t *tx)
{
	if (!tx)
	{
		return MAUI_TX_ERROR_INVALID_ARG;
	}

	LOG_TRACE("Waiting for TX worker thread to finish");
	if (!maui_thread_join(tx->thread, NULL))
	{
		LOG_ERROR("Failed to join TX worker thread");
		maui_tx_set_state(tx, MAUI_TX_STATE_ERROR, MAUI_TX_ERROR_THREAD_JOIN, "Failed to join TX worker thread");
		return MAUI_TX_ERROR_THREAD_JOIN;
	}

	return (maui_tx_error_t)atomic_load_explicit(&tx->err, memory_order_acquire);
}

maui_tx_error_t maui_tx_close(maui_tx_handle_t *tx)
{
	if (!tx)
	{
		return MAUI_TX_ERROR_INVALID_ARG;
	}

	LOG_TRACE("Closing TX handle");

	if (tx->pcap)
	{
		maui_pcap_close(tx->pcap);
		tx->pcap = NULL;
	}

	if (tx->tbuck)
	{
		maui_tbuck_destroy(tx->tbuck);
		tx->tbuck = NULL;
	}

	maui_map_free(&tx->arpcache);
	maui_mutex_destroy(&tx->tx_lock);

	LOG_DEBUG("Closed TX handle");
	return MAUI_TX_SUCCESS;
}
