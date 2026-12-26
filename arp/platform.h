#ifndef MAUI_PLATFORM_H
#define MAUI_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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

/* Platform raw L2 packet capture / injection */
typedef struct maui_raw_pcap maui_raw_pcap_t;

typedef enum
{
	MAUI_RAW_PCAP_OK      = 0,
	MAUI_RAW_PCAP_TIMEOUT = 1,
	MAUI_RAW_PCAP_BREAK   = 2,
	MAUI_RAW_PCAP_ERR     = -1,
} maui_raw_pcap_status_t;

maui_raw_pcap_t *maui_raw_pcap_open(const char *ifname, const char *bpf_filter, uint32_t netmask, int snaplen, int timeout_ms);
void maui_raw_pcap_close(maui_raw_pcap_t *p);
void maui_raw_pcap_break(maui_raw_pcap_t *p);

bool maui_raw_pcap_send(maui_raw_pcap_t *p, const uint8_t *buf, size_t len);
maui_raw_pcap_status_t maui_raw_pcap_recv(maui_raw_pcap_t *p, const uint8_t **buf, size_t *len);

#endif /* MAUI_PLATFORM_H */
