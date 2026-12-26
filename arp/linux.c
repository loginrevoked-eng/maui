#if defined(__linux__)

#include "platform.h"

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

#endif
