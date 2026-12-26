#ifndef MAUI_SET_H
#define MAUI_SET_H

#include "val.h"
#include <stdbool.h>
#include <stddef.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef CRITICAL_SECTION maui_set_mutext_t;
#else
#include <pthread.h>
typedef pthread_mutex_t maui_set_mutext_t;
#endif

typedef enum
{
    MAUI_SET_SLOT_EMPTY = 0,
    MAUI_SET_SLOT_OCCUPIED,
    MAUI_SET_SLOT_TOMBSTONE
} maui_set_slot_state_t;

typedef struct
{
    maui_val_t val;
    maui_set_slot_state_t state;
    size_t order_idx;
} maui_set_entry_t;

typedef struct
{
    maui_set_entry_t *entries;
    size_t *order;
    size_t order_cap;
    size_t order_count;
    size_t cap;
    size_t count;
    size_t tombstones;
    maui_set_mutext_t lock;
} maui_set_t;

/* Set-level lock/unlock abstractions */
void maui_set_lock(maui_set_t *s);
void maui_set_unlock(maui_set_t *s);

bool maui_set_init(maui_set_t *s, size_t initial_cap);
void maui_set_free(maui_set_t *s);
void maui_set_clear(maui_set_t *s);

/* Membership & removal */
bool maui_set_has(maui_set_t *s, maui_val_t val);
bool maui_set_has_bool(maui_set_t *s, bool v);
bool maui_set_has_i32(maui_set_t *s, i32 v);
bool maui_set_has_i64(maui_set_t *s, i64 v);
bool maui_set_has_u32(maui_set_t *s, u32 v);
bool maui_set_has_u64(maui_set_t *s, u64 v);
bool maui_set_has_f64(maui_set_t *s, f64 v);
bool maui_set_has_str(maui_set_t *s, const char *v);
bool maui_set_has_ptr(maui_set_t *s, void *v);
bool maui_set_has_mac(maui_set_t *s, const u8 mac[6]);

bool maui_set_del(maui_set_t *s, maui_val_t val);
bool maui_set_del_bool(maui_set_t *s, bool v);
bool maui_set_del_i32(maui_set_t *s, i32 v);
bool maui_set_del_i64(maui_set_t *s, i64 v);
bool maui_set_del_u32(maui_set_t *s, u32 v);
bool maui_set_del_u64(maui_set_t *s, u64 v);
bool maui_set_del_f64(maui_set_t *s, f64 v);
bool maui_set_del_str(maui_set_t *s, const char *v);
bool maui_set_del_ptr(maui_set_t *s, void *v);
bool maui_set_del_mac(maui_set_t *s, const u8 mac[6]);

/* Insertion */
bool maui_set_add(maui_set_t *s, maui_val_t val);
bool maui_set_add_bool(maui_set_t *s, bool v);
bool maui_set_add_i32(maui_set_t *s, i32 v);
bool maui_set_add_i64(maui_set_t *s, i64 v);
bool maui_set_add_u32(maui_set_t *s, u32 v);
bool maui_set_add_u64(maui_set_t *s, u64 v);
bool maui_set_add_f64(maui_set_t *s, f64 v);
bool maui_set_add_str(maui_set_t *s, const char *v);
bool maui_set_add_ptr(maui_set_t *s, void *v);
bool maui_set_add_mac(maui_set_t *s, const u8 mac[6]);

/* Ordered inspection & removal (LIFO / most recently added) */
maui_val_t *maui_set_last(maui_set_t *s);
const maui_val_t *maui_set_last_const(maui_set_t *s);
bool maui_set_last_bool(maui_set_t *s, bool *out);
bool maui_set_last_i32(maui_set_t *s, i32 *out);
bool maui_set_last_i64(maui_set_t *s, i64 *out);
bool maui_set_last_u32(maui_set_t *s, u32 *out);
bool maui_set_last_u64(maui_set_t *s, u64 *out);
bool maui_set_last_f64(maui_set_t *s, f64 *out);
bool maui_set_last_str(maui_set_t *s, const char **out);
bool maui_set_last_ptr(maui_set_t *s, void **out);
bool maui_set_last_mac(maui_set_t *s, u8 out[6]);

bool maui_set_pop(maui_set_t *s, maui_val_t *out);
bool maui_set_pop_bool(maui_set_t *s, bool *out);
bool maui_set_pop_i32(maui_set_t *s, i32 *out);
bool maui_set_pop_i64(maui_set_t *s, i64 *out);
bool maui_set_pop_u32(maui_set_t *s, u32 *out);
bool maui_set_pop_u64(maui_set_t *s, u64 *out);
bool maui_set_pop_f64(maui_set_t *s, f64 *out);
bool maui_set_pop_str(maui_set_t *s, char **out);
bool maui_set_pop_ptr(maui_set_t *s, void **out);
bool maui_set_pop_mac(maui_set_t *s, u8 out[6]);

#endif
