#if defined(_WIN32)

#include "platform.h"

#include <stdlib.h>

typedef struct
{
	maui_thread_fn fn;
	void          *arg;
	void          *ret;
} maui_win32_thr_ctx_t;

static DWORD WINAPI win32_thread_trampoline(LPVOID param)
{
	maui_win32_thr_ctx_t *ctx = (maui_win32_thr_ctx_t *)param;
	ctx->ret = ctx->fn(ctx->arg);
	return 0;
}

bool maui_mutex_init(maui_mutex_t *mtx)
{
	if (!mtx)
		return false;
	InitializeCriticalSection(mtx);
	return true;
}

void maui_mutex_destroy(maui_mutex_t *mtx)
{
	if (mtx)
		DeleteCriticalSection(mtx);
}

void maui_mutex_lock(maui_mutex_t *mtx)
{
	if (mtx)
		EnterCriticalSection(mtx);
}

void maui_mutex_unlock(maui_mutex_t *mtx)
{
	if (mtx)
		LeaveCriticalSection(mtx);
}

bool maui_thread_create(maui_thread_t *thr, maui_thread_fn fn, void *arg)
{
	if (!thr || !fn)
		return false;

	maui_win32_thr_ctx_t *ctx = malloc(sizeof(*ctx));
	if (!ctx)
		return false;

	ctx->fn = fn;
	ctx->arg = arg;
	ctx->ret = NULL;

	HANDLE handle = CreateThread(NULL, 0, win32_thread_trampoline, ctx, 0, NULL);
	if (!handle)
	{
		free(ctx);
		return false;
	}

	thr->handle = handle;
	thr->ctx = ctx;
	return true;
}

bool maui_thread_join(maui_thread_t thr, void **ret)
{
	if (!thr.handle || WaitForSingleObject(thr.handle, INFINITE) != WAIT_OBJECT_0)
		return false;

	CloseHandle(thr.handle);
	maui_win32_thr_ctx_t *ctx = (maui_win32_thr_ctx_t *)thr.ctx;
	if (ctx)
	{
		if (ret)
			*ret = ctx->ret;
		free(ctx);
	}
	else if (ret)
	{
		*ret = NULL;
	}

	return true;
}

uint64_t maui_now_ns(void)
{
	static LARGE_INTEGER freq = {0};
	if (freq.QuadPart == 0 && !QueryPerformanceFrequency(&freq))
		return 0;

	LARGE_INTEGER counter;
	QueryPerformanceCounter(&counter);
	uint64_t secs = (uint64_t)(counter.QuadPart / freq.QuadPart);
	uint64_t rem = (uint64_t)(counter.QuadPart % freq.QuadPart);
	return secs * 1000000000ULL + (rem * 1000000000ULL) / (uint64_t)freq.QuadPart;
}

#endif
