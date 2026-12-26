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
