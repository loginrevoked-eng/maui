#include "set.h"
#include <stdlib.h>
#include <string.h>

#define MAUI_SET_DEFAULT_CAP 16
#define MAUI_SET_LOAD_NUM 3
#define MAUI_SET_LOAD_DEN 4

static u64 maui_fnv1a_bytes(const void *data, size_t len)
{
    u64 hash = 14695981039346656037ULL;
    const u8 *p = (const u8 *)data;
    for (size_t i = 0; i < len; i++)
    {
        hash ^= (u64)p[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static u64 maui_val_hash(const maui_val_t *v)
{
    u64 seed = maui_fnv1a_bytes(&v->kind, sizeof(v->kind));
    switch (v->kind)
    {
    case MAUI_VAL_NONE:
        return seed;
    case MAUI_VAL_BOOL:
        return seed ^ maui_fnv1a_bytes(&v->as.b, sizeof(v->as.b));
    case MAUI_VAL_I32:
        return seed ^ maui_fnv1a_bytes(&v->as.i32_v, sizeof(v->as.i32_v));
    case MAUI_VAL_I64:
        return seed ^ maui_fnv1a_bytes(&v->as.i64_v, sizeof(v->as.i64_v));
    case MAUI_VAL_U32:
        return seed ^ maui_fnv1a_bytes(&v->as.u32_v, sizeof(v->as.u32_v));
    case MAUI_VAL_U64:
        return seed ^ maui_fnv1a_bytes(&v->as.u64_v, sizeof(v->as.u64_v));
    case MAUI_VAL_F64:
    {
        f64 norm = (v->as.f64_v == 0.0) ? 0.0 : v->as.f64_v;
        return seed ^ maui_fnv1a_bytes(&norm, sizeof(norm));
    }
    case MAUI_VAL_STR:
        return seed ^ (v->as.str ? maui_fnv1a_bytes(v->as.str, strlen(v->as.str)) : 0ULL);
    case MAUI_VAL_PTR:
        return seed ^ maui_fnv1a_bytes(&v->as.ptr, sizeof(v->as.ptr));
    case MAUI_VAL_MAC:
        return seed ^ maui_fnv1a_bytes(&v->as.mac, sizeof(v->as.mac));
    default:
        return seed;
    }
}

static bool maui_val_eq(const maui_val_t *a, const maui_val_t *b)
{
    if (a->kind != b->kind)
    {
        return false;
    }
    switch (a->kind)
    {
    case MAUI_VAL_NONE:
        return true;
    case MAUI_VAL_BOOL:
        return a->as.b == b->as.b;
    case MAUI_VAL_I32:
        return a->as.i32_v == b->as.i32_v;
    case MAUI_VAL_I64:
        return a->as.i64_v == b->as.i64_v;
    case MAUI_VAL_U32:
        return a->as.u32_v == b->as.u32_v;
    case MAUI_VAL_U64:
        return a->as.u64_v == b->as.u64_v;
    case MAUI_VAL_F64:
        return a->as.f64_v == b->as.f64_v;
    case MAUI_VAL_STR:
        if (!a->as.str || !b->as.str)
        {
            return a->as.str == b->as.str;
        }
        return strcmp(a->as.str, b->as.str) == 0;
    case MAUI_VAL_PTR:
        return a->as.ptr == b->as.ptr;
    case MAUI_VAL_MAC:
        return a->as.mac == b->as.mac;
    default:
        return false;
    }
}

static size_t maui_next_pow2(size_t n)
{
    size_t cap = MAUI_SET_DEFAULT_CAP;
    while (cap < n)
    {
        cap <<= 1;
    }
    return cap;
}

static maui_set_entry_t *maui_set_find_slot(maui_set_entry_t *entries, size_t cap, const maui_val_t *val)
{
    size_t mask = cap - 1;
    size_t idx = (size_t)maui_val_hash(val) & mask;
    maui_set_entry_t *first_tombstone = NULL;

    for (;;)
    {
        maui_set_entry_t *entry = &entries[idx];
        if (entry->state == MAUI_SET_SLOT_EMPTY)
        {
            return first_tombstone ? first_tombstone : entry;
        }
        if (entry->state == MAUI_SET_SLOT_TOMBSTONE)
        {
            if (!first_tombstone)
            {
                first_tombstone = entry;
            }
        }
        else if (maui_val_eq(&entry->val, val))
        {
            return entry;
        }
        idx = (idx + 1) & mask;
    }
}

static bool maui_set_order_push(maui_set_t *s, size_t slot_idx, size_t *out_order_idx)
{
    if (s->order_count == s->order_cap)
    {
        size_t new_cap = s->order_cap ? s->order_cap * 2 : MAUI_SET_DEFAULT_CAP;
        size_t *new_order = realloc(s->order, new_cap * sizeof(size_t));
        if (!new_order)
        {
            return false;
        }
        s->order = new_order;
        s->order_cap = new_cap;
    }
    *out_order_idx = s->order_count;
    s->order[s->order_count++] = slot_idx;
    return true;
}

static void maui_set_order_remove(maui_set_t *s, size_t order_idx)
{
    if (order_idx >= s->order_count)
    {
        return;
    }
    size_t last_idx = s->order_count - 1;
    if (order_idx != last_idx)
    {
        size_t moved_slot = s->order[last_idx];
        s->order[order_idx] = moved_slot;
        s->entries[moved_slot].order_idx = order_idx;
    }
    s->order_count--;
}

static bool maui_set_resize(maui_set_t *s, size_t new_cap)
{
    maui_set_entry_t *new_entries = calloc(new_cap, sizeof(maui_set_entry_t));
    if (!new_entries)
    {
        return false;
    }

    for (size_t i = 0; i < s->order_count; i++)
    {
        size_t old_slot_idx = s->order[i];
        maui_set_entry_t *old = &s->entries[old_slot_idx];
        maui_set_entry_t *dst = maui_set_find_slot(new_entries, new_cap, &old->val);
        dst->val = old->val;
        dst->state = MAUI_SET_SLOT_OCCUPIED;
        dst->order_idx = i;
        s->order[i] = (size_t)(dst - new_entries);
    }

    free(s->entries);
    s->entries = new_entries;
    s->cap = new_cap;
    s->tombstones = 0;
    return true;
}

void maui_set_lock(maui_set_t *s)
{
    if (!s)
    {
        return;
    }
#if defined(_WIN32)
    EnterCriticalSection(&s->lock);
#else
    pthread_mutex_lock(&s->lock);
#endif
}

void maui_set_unlock(maui_set_t *s)
{
    if (!s)
    {
        return;
    }
#if defined(_WIN32)
    LeaveCriticalSection(&s->lock);
#else
    pthread_mutex_unlock(&s->lock);
#endif
}

bool maui_set_init(maui_set_t *s, size_t initial_cap)
{
    if (!s)
    {
        return false;
    }
    size_t cap = maui_next_pow2(initial_cap);
    s->entries = calloc(cap, sizeof(maui_set_entry_t));
    if (!s->entries)
    {
        s->order = NULL;
        s->order_cap = 0;
        s->order_count = 0;
        s->cap = 0;
        s->count = 0;
        s->tombstones = 0;
        return false;
    }

    s->order = malloc(cap * sizeof(size_t));
    if (!s->order)
    {
        free(s->entries);
        s->entries = NULL;
        s->order_cap = 0;
        s->order_count = 0;
        s->cap = 0;
        s->count = 0;
        s->tombstones = 0;
        return false;
    }

#if defined(_WIN32)
    InitializeCriticalSection(&s->lock);
#else
    if (pthread_mutex_init(&s->lock, NULL) != 0)
    {
        free(s->order);
        free(s->entries);
        s->order = NULL;
        s->entries = NULL;
        s->order_cap = 0;
        s->order_count = 0;
        s->cap = 0;
        s->count = 0;
        s->tombstones = 0;
        return false;
    }
#endif

    s->order_cap = cap;
    s->order_count = 0;
    s->cap = cap;
    s->count = 0;
    s->tombstones = 0;
    return true;
}

void maui_set_clear(maui_set_t *s)
{
    if (!s || !s->entries)
    {
        return;
    }
    for (size_t i = 0; i < s->cap; i++)
    {
        if (s->entries[i].state == MAUI_SET_SLOT_OCCUPIED)
        {
            maui_val_free(&s->entries[i].val);
        }
        s->entries[i].state = MAUI_SET_SLOT_EMPTY;
        s->entries[i].order_idx = 0;
    }
    s->order_count = 0;
    s->count = 0;
    s->tombstones = 0;
}

void maui_set_free(maui_set_t *s)
{
    if (!s)
    {
        return;
    }
    maui_set_clear(s);
    free(s->entries);
    free(s->order);
    s->entries = NULL;
    s->order = NULL;
    s->order_cap = 0;
    s->cap = 0;

#if defined(_WIN32)
    DeleteCriticalSection(&s->lock);
#else
    pthread_mutex_destroy(&s->lock);
#endif
}

bool maui_set_add(maui_set_t *s, maui_val_t val)
{
    if (!s || val.kind == MAUI_VAL_NONE)
    {
        maui_val_free(&val);
        return false;
    }

    if (!s->entries && !maui_set_init(s, MAUI_SET_DEFAULT_CAP))
    {
        maui_val_free(&val);
        return false;
    }

    maui_set_entry_t *slot = maui_set_find_slot(s->entries, s->cap, &val);
    if (slot->state == MAUI_SET_SLOT_OCCUPIED)
    {
        /* Duplicate rejected: free incoming value and keep existing */
        maui_val_free(&val);
        return false;
    }

    if ((s->count + s->tombstones + 1) * MAUI_SET_LOAD_DEN > s->cap * MAUI_SET_LOAD_NUM)
    {
        if (!maui_set_resize(s, s->cap * 2))
        {
            maui_val_free(&val);
            return false;
        }
        /* Re-locate target slot after resize */
        slot = maui_set_find_slot(s->entries, s->cap, &val);
    }

    size_t slot_idx = (size_t)(slot - s->entries);
    size_t order_idx = 0;
    if (!maui_set_order_push(s, slot_idx, &order_idx))
    {
        maui_val_free(&val);
        return false;
    }

    if (slot->state == MAUI_SET_SLOT_TOMBSTONE)
    {
        s->tombstones--;
    }

    slot->val = val;
    slot->state = MAUI_SET_SLOT_OCCUPIED;
    slot->order_idx = order_idx;
    s->count++;
    return true;
}


bool maui_set_add_bool(maui_set_t *s, bool v) { return maui_set_add(s, maui_val_bool(v)); }
bool maui_set_add_i32(maui_set_t *s, i32 v)   { return maui_set_add(s, maui_val_i32(v)); }
bool maui_set_add_i64(maui_set_t *s, i64 v)   { return maui_set_add(s, maui_val_i64(v)); }
bool maui_set_add_u32(maui_set_t *s, u32 v)   { return maui_set_add(s, maui_val_u32(v)); }
bool maui_set_add_u64(maui_set_t *s, u64 v)   { return maui_set_add(s, maui_val_u64(v)); }
bool maui_set_add_f64(maui_set_t *s, f64 v)   { return maui_set_add(s, maui_val_f64(v)); }
bool maui_set_add_ptr(maui_set_t *s, void *v) { return maui_set_add(s, maui_val_ptr(v)); }

bool maui_set_add_str(maui_set_t *s, const char *v)
{
    if (!v)
    {
        return false;
    }
    maui_val_t val = maui_val_str(v);
    if (val.kind == MAUI_VAL_NONE)
    {
        return false;
    }
    return maui_set_add(s, val);
}

bool maui_set_add_mac(maui_set_t *s, const u8 mac[6])
{
    if (!mac)
    {
        return false;
    }
    return maui_set_add(s, maui_val_mac(mac));
}

bool maui_set_has(maui_set_t *s, maui_val_t val)
{
    if (!s || !s->entries || s->count == 0 || val.kind == MAUI_VAL_NONE)
    {
        return false;
    }
    maui_set_entry_t *slot = maui_set_find_slot(s->entries, s->cap, &val);
    return slot->state == MAUI_SET_SLOT_OCCUPIED;
}

bool maui_set_has_bool(maui_set_t *s, bool v) { return maui_set_has(s, maui_val_bool(v)); }
bool maui_set_has_i32(maui_set_t *s, i32 v)   { return maui_set_has(s, maui_val_i32(v)); }
bool maui_set_has_i64(maui_set_t *s, i64 v)   { return maui_set_has(s, maui_val_i64(v)); }
bool maui_set_has_u32(maui_set_t *s, u32 v)   { return maui_set_has(s, maui_val_u32(v)); }
bool maui_set_has_u64(maui_set_t *s, u64 v)   { return maui_set_has(s, maui_val_u64(v)); }
bool maui_set_has_f64(maui_set_t *s, f64 v)   { return maui_set_has(s, maui_val_f64(v)); }
bool maui_set_has_ptr(maui_set_t *s, void *v) { return maui_set_has(s, maui_val_ptr(v)); }

bool maui_set_has_str(maui_set_t *s, const char *v)
{
    if (!v)
    {
        return false;
    }
    maui_val_t probe = { .kind = MAUI_VAL_STR, .as.str = (char *)v };
    return maui_set_has(s, probe);
}

bool maui_set_has_mac(maui_set_t *s, const u8 mac[6])
{
    if (!mac)
    {
        return false;
    }
    return maui_set_has(s, maui_val_mac(mac));
}

bool maui_set_del(maui_set_t *s, maui_val_t val)
{
    if (!s || !s->entries || s->count == 0 || val.kind == MAUI_VAL_NONE)
    {
        return false;
    }
    maui_set_entry_t *slot = maui_set_find_slot(s->entries, s->cap, &val);
    if (slot->state != MAUI_SET_SLOT_OCCUPIED)
    {
        return false;
    }

    maui_set_order_remove(s, slot->order_idx);
    maui_val_free(&slot->val);
    slot->state = MAUI_SET_SLOT_TOMBSTONE;
    slot->order_idx = 0;
    s->count--;
    s->tombstones++;
    return true;
}

bool maui_set_del_bool(maui_set_t *s, bool v) { return maui_set_del(s, maui_val_bool(v)); }
bool maui_set_del_i32(maui_set_t *s, i32 v)   { return maui_set_del(s, maui_val_i32(v)); }
bool maui_set_del_i64(maui_set_t *s, i64 v)   { return maui_set_del(s, maui_val_i64(v)); }
bool maui_set_del_u32(maui_set_t *s, u32 v)   { return maui_set_del(s, maui_val_u32(v)); }
bool maui_set_del_u64(maui_set_t *s, u64 v)   { return maui_set_del(s, maui_val_u64(v)); }
bool maui_set_del_f64(maui_set_t *s, f64 v)   { return maui_set_del(s, maui_val_f64(v)); }
bool maui_set_del_ptr(maui_set_t *s, void *v) { return maui_set_del(s, maui_val_ptr(v)); }

bool maui_set_del_str(maui_set_t *s, const char *v)
{
    if (!v)
    {
        return false;
    }
    maui_val_t probe = { .kind = MAUI_VAL_STR, .as.str = (char *)v };
    return maui_set_del(s, probe);
}

bool maui_set_del_mac(maui_set_t *s, const u8 mac[6])
{
    if (!mac)
    {
        return false;
    }
    return maui_set_del(s, maui_val_mac(mac));
}

const maui_val_t *maui_set_last_const(maui_set_t *s)
{
    if (!s || !s->entries || !s->order || s->order_count == 0)
    {
        return NULL;
    }
    size_t slot_idx = s->order[s->order_count - 1];
    return &s->entries[slot_idx].val;
}

maui_val_t *maui_set_last(maui_set_t *s)
{
    return (maui_val_t *)maui_set_last_const(s);
}

bool maui_set_last_bool(maui_set_t *s, bool *out)       { return maui_val_get_bool(maui_set_last_const(s), out); }
bool maui_set_last_i32(maui_set_t *s, i32 *out)         { return maui_val_get_i32(maui_set_last_const(s), out); }
bool maui_set_last_i64(maui_set_t *s, i64 *out)         { return maui_val_get_i64(maui_set_last_const(s), out); }
bool maui_set_last_u32(maui_set_t *s, u32 *out)         { return maui_val_get_u32(maui_set_last_const(s), out); }
bool maui_set_last_u64(maui_set_t *s, u64 *out)         { return maui_val_get_u64(maui_set_last_const(s), out); }
bool maui_set_last_f64(maui_set_t *s, f64 *out)         { return maui_val_get_f64(maui_set_last_const(s), out); }
bool maui_set_last_str(maui_set_t *s, const char **out) { return maui_val_get_str(maui_set_last_const(s), out); }
bool maui_set_last_ptr(maui_set_t *s, void **out)       { return maui_val_get_ptr(maui_set_last_const(s), out); }
bool maui_set_last_mac(maui_set_t *s, u8 out[6])        { return maui_val_get_mac(maui_set_last_const(s), out); }

bool maui_set_pop(maui_set_t *s, maui_val_t *out)
{
    if (!s || !s->entries || !s->order || s->order_count == 0)
    {
        return false;
    }

    size_t last_order_idx = s->order_count - 1;
    size_t slot_idx = s->order[last_order_idx];
    maui_set_entry_t *slot = &s->entries[slot_idx];

    if (out)
    {
        /* Transfer ownership of the maui_val_t (including any heap string) to caller */
        *out = slot->val;
    }
    else
    {
        maui_val_free(&slot->val);
    }

    slot->val.kind = MAUI_VAL_NONE;
    slot->state = MAUI_SET_SLOT_TOMBSTONE;
    slot->order_idx = 0;

    s->order_count--;
    s->count--;
    s->tombstones++;
    return true;
}

bool maui_set_pop_bool(maui_set_t *s, bool *out)
{
    const maui_val_t *v = maui_set_last_const(s);
    if (!v || v->kind != MAUI_VAL_BOOL) return false;
    if (out) *out = v->as.b;
    return maui_set_pop(s, NULL);
}

bool maui_set_pop_i32(maui_set_t *s, i32 *out)
{
    const maui_val_t *v = maui_set_last_const(s);
    if (!v || v->kind != MAUI_VAL_I32) return false;
    if (out) *out = v->as.i32_v;
    return maui_set_pop(s, NULL);
}

bool maui_set_pop_i64(maui_set_t *s, i64 *out)
{
    const maui_val_t *v = maui_set_last_const(s);
    if (!v || v->kind != MAUI_VAL_I64) return false;
    if (out) *out = v->as.i64_v;
    return maui_set_pop(s, NULL);
}

bool maui_set_pop_u32(maui_set_t *s, u32 *out)
{
    const maui_val_t *v = maui_set_last_const(s);
    if (!v || v->kind != MAUI_VAL_U32) return false;
    if (out) *out = v->as.u32_v;
    return maui_set_pop(s, NULL);
}

bool maui_set_pop_u64(maui_set_t *s, u64 *out)
{
    const maui_val_t *v = maui_set_last_const(s);
    if (!v || v->kind != MAUI_VAL_U64) return false;
    if (out) *out = v->as.u64_v;
    return maui_set_pop(s, NULL);
}

bool maui_set_pop_f64(maui_set_t *s, f64 *out)
{
    const maui_val_t *v = maui_set_last_const(s);
    if (!v || v->kind != MAUI_VAL_F64) return false;
    if (out) *out = v->as.f64_v;
    return maui_set_pop(s, NULL);
}

bool maui_set_pop_str(maui_set_t *s, char **out)
{
    const maui_val_t *v = maui_set_last_const(s);
    if (!v || v->kind != MAUI_VAL_STR) return false;
    maui_val_t popped;
    if (!maui_set_pop(s, &popped)) return false;
    if (out)
    {
        *out = popped.as.str; /* Caller owns and must free() */
    }
    else
    {
        maui_val_free(&popped);
    }
    return true;
}

bool maui_set_pop_ptr(maui_set_t *s, void **out)
{
    const maui_val_t *v = maui_set_last_const(s);
    if (!v || v->kind != MAUI_VAL_PTR) return false;
    if (out) *out = v->as.ptr;
    return maui_set_pop(s, NULL);
}

bool maui_set_pop_mac(maui_set_t *s, u8 out[6])
{
    const maui_val_t *v = maui_set_last_const(s);
    if (!v || v->kind != MAUI_VAL_MAC) return false;
    if (out && !maui_val_get_mac(v, out)) return false;
    return maui_set_pop(s, NULL);
}
