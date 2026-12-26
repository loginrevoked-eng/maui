#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
    #define _POSIX_C_SOURCE 199309L
#endif

#include "cookie.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(_WIN32)
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
    #include <bcrypt.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    #include <stdlib.h>
#else
    #include <fcntl.h>
    #include <sys/random.h>
    #include <time.h>
    #include <unistd.h>
#endif

#define FNV_OFFSET_BASIS_32 2166136261U
#define FNV_PRIME_32        16777619U

static uint32_t g_seed = 0;
static bool g_seeded = false;

typedef struct
{
    uint8_t src_ip[4];
    uint16_t src_port;
    uint8_t dst_ip[4];
    uint16_t dst_port;
} maui_packet_cookie_t;

static uint32_t maui_pcap_randu32(void)
{
    uint32_t val = 0;

#if defined(_WIN32)
    if (BCryptGenRandom(NULL, (PUCHAR)&val, sizeof(val), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) {
        return val;
    }
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    return (uint32_t)qpc.QuadPart ^ (uint32_t)GetCurrentProcessId();

#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(&val, sizeof(val));
    return val;

#else
    if (getrandom(&val, sizeof(val), 0) == (ssize_t)sizeof(val)) {
        return val;
    }
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, &val, sizeof(val));
        close(fd);
        if (n == (ssize_t)sizeof(val)) {
            return val;
        }
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)ts.tv_nsec ^ (uint32_t)ts.tv_sec ^ (uint32_t)getpid();
#endif
}

static inline void write_u16_be(uint8_t *buf, uint16_t value)
{
    buf[0] = (uint8_t)(value >> 8);
    buf[1] = (uint8_t)(value & 0xFF);
}

static void ensure_seeded(void)
{
    if (!g_seeded) {
        g_seed = maui_pcap_randu32();
        g_seeded = true;
    }
}

static uint32_t fnv1a_32_seeded(uint32_t seed, const void *data, size_t len)
{
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t h = FNV_OFFSET_BASIS_32 ^ seed;

    for (size_t i = 0; i < len; i++) {
        h ^= bytes[i];
        h *= FNV_PRIME_32;
    }

    /* Final avalanche mix so upper and lower bits diffuse evenly */
    h ^= h >> 16;
    h *= 0x85ebca6bU;
    h ^= h >> 13;

    return h;
}

static uint32_t maui_packet_cookie_to_bytes(const maui_packet_cookie_t *cookie, uint8_t *out, uint32_t cap)
{
    if (!cookie || !out || cap < 12) {
        return 0;
    }

    memcpy(out, cookie->src_ip, 4);
    write_u16_be(out + 4, cookie->src_port);
    memcpy(out + 6, cookie->dst_ip, 4);
    write_u16_be(out + 10, cookie->dst_port);

    return 12;
}

static uint32_t compute_cookie(maui_packet_cookie_t cookie)
{
    ensure_seeded();

    uint8_t tuple[12];
    uint32_t len = maui_packet_cookie_to_bytes(&cookie, tuple, sizeof(tuple));
    return fnv1a_32_seeded(g_seed, tuple, len);
}

void maui_pcap_sign_pkt(struct eth_hdr_t *eth)
{
    if (eth == NULL) {
        return;
    }

    maui_packet_cookie_t cookie;
    memcpy(cookie.src_ip, eth->ip.src_ip, 4);
    cookie.src_port = eth->ip.tcp.src_port;
    memcpy(cookie.dst_ip, eth->ip.dst_ip, 4);
    cookie.dst_port = eth->ip.tcp.dst_port;

    eth->ip.tcp.seq = compute_cookie(cookie);
}

int maui_pcap_check_cookie(const struct eth_hdr_t *reply)
{
    if (reply == NULL) {
        return 1;
    }

    maui_packet_cookie_t cookie;
    memcpy(cookie.src_ip, reply->ip.dst_ip, 4);
    cookie.src_port = reply->ip.tcp.dst_port;
    memcpy(cookie.dst_ip, reply->ip.src_ip, 4);
    cookie.dst_port = reply->ip.tcp.src_port;

    uint32_t expected = compute_cookie(cookie);
    return (reply->ip.tcp.ack - 1u == expected) ? 0 : 1;
}
