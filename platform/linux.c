#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#if defined(__linux__)

#include "platform.h"

#include <time.h>

bool maui_mutex_init(maui_mutex_t *mtx)
{
	return mtx && pthread_mutex_init(mtx, NULL) == 0;
}

void maui_mutex_destroy(maui_mutex_t *mtx)
{
	if (mtx)
		pthread_mutex_destroy(mtx);
}

void maui_mutex_lock(maui_mutex_t *mtx)
{
	if (mtx)
		pthread_mutex_lock(mtx);
}

void maui_mutex_unlock(maui_mutex_t *mtx)
{
	if (mtx)
		pthread_mutex_unlock(mtx);
}

bool maui_condvar_init(maui_condvar_t *cv)
{
	if (!cv)
		return false;

	pthread_condattr_t attr;
	if (pthread_condattr_init(&attr) != 0)
		return false;

	if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) != 0)
	{
		pthread_condattr_destroy(&attr);
		return false;
	}

	bool ok = (pthread_cond_init(cv, &attr) == 0);
	pthread_condattr_destroy(&attr);
	return ok;
}

void maui_condvar_destroy(maui_condvar_t *cv)
{
	if (cv)
		pthread_cond_destroy(cv);
}

void maui_condvar_wait(maui_condvar_t *cv, maui_mutex_t *mtx)
{
	if (cv && mtx)
		pthread_cond_wait(cv, mtx);
}

bool maui_condvar_timedwait(maui_condvar_t *cv, maui_mutex_t *mtx, uint64_t timeout_ns)
{
	if (!cv || !mtx)
		return false;

	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return false;

	uint64_t nsec = (uint64_t)ts.tv_nsec + (timeout_ns % 1000000000ULL);
	ts.tv_sec += (time_t)(timeout_ns / 1000000000ULL + nsec / 1000000000ULL);
	ts.tv_nsec = (long)(nsec % 1000000000ULL);

	return pthread_cond_timedwait(cv, mtx, &ts) == 0;
}

void maui_condvar_signal(maui_condvar_t *cv)
{
	if (cv)
		pthread_cond_signal(cv);
}

void maui_condvar_broadcast(maui_condvar_t *cv)
{
	if (cv)
		pthread_cond_broadcast(cv);
}

bool maui_thread_create(maui_thread_t *thr, maui_thread_fn fn, void *arg)
{
	return thr && fn && pthread_create(thr, NULL, fn, arg) == 0;
}

bool maui_thread_join(maui_thread_t thr, void **ret)
{
	return pthread_join(thr, ret) == 0;
}

uint64_t maui_now_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

#endif
