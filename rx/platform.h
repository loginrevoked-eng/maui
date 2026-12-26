#ifndef MAUI_PLATFORM_H
#define MAUI_PLATFORM_H

#include <stdbool.h>

#if defined(_WIN32)
	#define WIN32_LEAN_AND_MEAN
	#include <windows.h>

	typedef CRITICAL_SECTION maui_mutex_t;
	typedef struct
	{
		HANDLE handle;
		void  *ctx;
	} maui_thread_t;
#elif defined(__linux__)
	#include <pthread.h>

	typedef pthread_mutex_t  maui_mutex_t;
	typedef pthread_t        maui_thread_t;
#else
	#error "maui: unsupported platform (only Windows and Linux are supported)"
#endif

typedef void *(*maui_thread_fn)(void *arg);

bool maui_mutex_init(maui_mutex_t *mtx);
void maui_mutex_destroy(maui_mutex_t *mtx);
void maui_mutex_lock(maui_mutex_t *mtx);
void maui_mutex_unlock(maui_mutex_t *mtx);

bool maui_thread_create(maui_thread_t *thr, maui_thread_fn fn, void *arg);
bool maui_thread_join(maui_thread_t thr, void **ret);

#endif
