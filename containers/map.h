#ifndef MAUI_MAP_H
#define MAUI_MAP_H

#include "val.h"
#include <stdbool.h>
#include <stddef.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef CRITICAL_SECTION maui_map_mutext_t;
#else
#include <pthread.h>
typedef pthread_mutex_t maui_map_mutext_t;
#endif

typedef enum
{
    MAUI_MAP_SLOT_EMPTY = 0,
    MAUI_MAP_SLOT_OCCUPIED,
    MAUI_MAP_SLOT_TOMBSTONE
} maui_map_slot_state_t;

typedef struct
{
    char *key;
    maui_val_t val;
    maui_map_slot_state_t state;
} maui_map_entry_t;

typedef struct
{
    maui_map_entry_t *entries;
    size_t cap;
    size_t count;
    size_t tombstones;
    maui_map_mutext_t lock;
} maui_map_t;

/* Map-level lock/unlock abstractions */
void maui_map_lock(maui_map_t *m);
void maui_map_unlock(maui_map_t *m);

bool maui_map_init(maui_map_t *m, size_t initial_cap);
void maui_map_free(maui_map_t *m);
void maui_map_clear(maui_map_t *m);

bool maui_map_has(maui_map_t *m, const char *key);
bool maui_map_del(maui_map_t *m, const char *key);

bool maui_map_set(maui_map_t *m, const char *key, maui_val_t val);
bool maui_map_set_bool(maui_map_t *m, const char *key, bool v);
bool maui_map_set_i32(maui_map_t *m, const char *key, i32 v);
bool maui_map_set_i64(maui_map_t *m, const char *key, i64 v);
bool maui_map_set_u32(maui_map_t *m, const char *key, u32 v);
bool maui_map_set_u64(maui_map_t *m, const char *key, u64 v);
bool maui_map_set_f64(maui_map_t *m, const char *key, f64 v);
bool maui_map_set_str(maui_map_t *m, const char *key, const char *v);
bool maui_map_set_ptr(maui_map_t *m, const char *key, void *v);
bool maui_map_set_mac(maui_map_t *m, const char *key, const u8 mac[6]);

maui_val_t *maui_map_get(maui_map_t *m, const char *key);
const maui_val_t *maui_map_get_const(maui_map_t *m, const char *key);
bool maui_map_get_bool(maui_map_t *m, const char *key, bool *out);
bool maui_map_get_i32(maui_map_t *m, const char *key, i32 *out);
bool maui_map_get_i64(maui_map_t *m, const char *key, i64 *out);
bool maui_map_get_u32(maui_map_t *m, const char *key, u32 *out);
bool maui_map_get_u64(maui_map_t *m, const char *key, u64 *out);
bool maui_map_get_f64(maui_map_t *m, const char *key, f64 *out);
bool maui_map_get_str(maui_map_t *m, const char *key, const char **out);
bool maui_map_get_ptr(maui_map_t *m, const char *key, void **out);
bool maui_map_get_mac(maui_map_t *m, const char *key, u8 out[6]);

#endif
