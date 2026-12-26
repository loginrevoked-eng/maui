#include "tx.h"

#include <stddef.h>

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
	if (!tx)
	{
		return true;
	}

	if (atomic_load_explicit(&tx->stop, memory_order_acquire))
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
