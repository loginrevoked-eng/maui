#ifndef MAUI_SHARED_PLATFORM_H
#define MAUI_SHARED_PLATFORM_H

#include <stdbool.h>
#include <stdint.h>

#if defined(_WIN32)
	#ifndef WIN32_LEAN_AND_MEAN
		#define WIN32_LEAN_AND_MEAN
	#endif
	#include <windows.h>

	typedef CRITICAL_SECTION   maui_mutex_t;
	typedef CONDITION_VARIABLE maui_condvar_t;
	typedef struct
	{
		HANDLE handle;
		void  *ctx;
	} maui_thread_t;
#elif defined(__linux__)
	#include <pthread.h>

	typedef pthread_mutex_t maui_mutex_t;
	typedef pthread_cond_t  maui_condvar_t;
	typedef pthread_t       maui_thread_t;
#else
	#error "maui: unsupported platform (only Windows and Linux are supported)"
#endif

typedef void *(*maui_thread_fn)(void *arg);

bool maui_mutex_init(maui_mutex_t *mtx);
void maui_mutex_destroy(maui_mutex_t *mtx);
void maui_mutex_lock(maui_mutex_t *mtx);
void maui_mutex_unlock(maui_mutex_t *mtx);

bool maui_condvar_init(maui_condvar_t *cv);
void maui_condvar_destroy(maui_condvar_t *cv);
void maui_condvar_wait(maui_condvar_t *cv, maui_mutex_t *mtx);
bool maui_condvar_timedwait(maui_condvar_t *cv, maui_mutex_t *mtx, uint64_t timeout_ns);
void maui_condvar_signal(maui_condvar_t *cv);
void maui_condvar_broadcast(maui_condvar_t *cv);

bool maui_thread_create(maui_thread_t *thr, maui_thread_fn fn, void *arg);
bool maui_thread_join(maui_thread_t thr, void **ret);

uint64_t maui_now_ns(void);

#endif
