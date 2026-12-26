#include "map.h"
#include <stdlib.h>
#include <string.h>

#define MAUI_MAP_DEFAULT_CAP 16
#define MAUI_MAP_LOAD_NUM 3
#define MAUI_MAP_LOAD_DEN 4

static bool maui_map_mutex_init(maui_map_mutext_t *mtx)
{
#if defined(_WIN32)
    InitializeCriticalSection(mtx);
    return true;
#else
    return pthread_mutex_init(mtx, NULL) == 0;
#endif
}

static void maui_map_mutex_destroy(maui_map_mutext_t *mtx)
{
#if defined(_WIN32)
    DeleteCriticalSection(mtx);
#else
    pthread_mutex_destroy(mtx);
#endif
}

static void maui_map_mutex_lock(maui_map_mutext_t *mtx)
{
#if defined(_WIN32)
    EnterCriticalSection(mtx);
#else
    pthread_mutex_lock(mtx);
#endif
}

static void maui_map_mutex_unlock(maui_map_mutext_t *mtx)
{
#if defined(_WIN32)
    LeaveCriticalSection(mtx);
#else
    pthread_mutex_unlock(mtx);
#endif
}

void maui_map_lock(maui_map_t *m)
{
    if (!m)
    {
        return;
    }
    maui_map_mutex_lock(&m->lock);
}

void maui_map_unlock(maui_map_t *m)
{
    if (!m)
    {
        return;
    }
    maui_map_mutex_unlock(&m->lock);
}

static u64 maui_fnv1a_hash(const char *key)
{
    u64 hash = 14695981039346656037ULL;
    const u8 *p = (const u8 *)key;
    while (*p)
    {
        hash ^= (u64)(*p++);
        hash *= 1099511628211ULL;
    }
    return hash;
}

static char *maui_map_strdup(const char *s)
{
    size_t len = strlen(s) + 1;
    char *copy = malloc(len);
    if (copy)
    {
        memcpy(copy, s, len);
    }
    return copy;
}

static size_t maui_next_pow2(size_t n)
{
    size_t cap = MAUI_MAP_DEFAULT_CAP;
    while (cap < n)
    {
        cap <<= 1;
    }
    return cap;
}

static maui_map_entry_t *maui_find_slot(maui_map_entry_t *entries, size_t cap, const char *key)
{
    size_t mask = cap - 1;
    size_t idx = (size_t)maui_fnv1a_hash(key) & mask;
    maui_map_entry_t *first_tombstone = NULL;

    for (;;)
    {
        maui_map_entry_t *entry = &entries[idx];
        if (entry->state == MAUI_MAP_SLOT_EMPTY)
        {
            return first_tombstone ? first_tombstone : entry;
        }
        if (entry->state == MAUI_MAP_SLOT_TOMBSTONE)
        {
            if (!first_tombstone)
            {
                first_tombstone = entry;
            }
        }
        else if (strcmp(entry->key, key) == 0)
        {
            return entry;
        }
        idx = (idx + 1) & mask;
    }
}

static bool maui_map_resize(maui_map_t *m, size_t new_cap)
{
    maui_map_entry_t *new_entries = calloc(new_cap, sizeof(maui_map_entry_t));
    if (!new_entries)
    {
        return false;
    }

    for (size_t i = 0; i < m->cap; i++)
    {
        maui_map_entry_t *old = &m->entries[i];
        if (old->state == MAUI_MAP_SLOT_OCCUPIED)
        {
            maui_map_entry_t *dst = maui_find_slot(new_entries, new_cap, old->key);
            dst->key = old->key;
            dst->val = old->val;
            dst->state = MAUI_MAP_SLOT_OCCUPIED;
        }
    }

    free(m->entries);
    m->entries = new_entries;
    m->cap = new_cap;
    m->tombstones = 0;
    return true;
}

static void maui_map_clear_unlocked(maui_map_t *m)
{
    if (!m || !m->entries)
    {
        return;
    }
    for (size_t i = 0; i < m->cap; i++)
    {
        if (m->entries[i].state == MAUI_MAP_SLOT_OCCUPIED)
        {
            free(m->entries[i].key);
            maui_val_free(&m->entries[i].val);
        }
        m->entries[i].key = NULL;
        m->entries[i].state = MAUI_MAP_SLOT_EMPTY;
    }
    m->count = 0;
    m->tombstones = 0;
}

static bool maui_map_set_unlocked(maui_map_t *m, const char *key, maui_val_t val)
{
    if (!m || !m->entries || !key)
    {
        maui_val_free(&val);
        return false;
    }

    if ((m->count + m->tombstones + 1) * MAUI_MAP_LOAD_DEN > m->cap * MAUI_MAP_LOAD_NUM)
    {
        if (!maui_map_resize(m, m->cap * 2))
        {
            maui_val_free(&val);
            return false;
        }
    }

    maui_map_entry_t *slot = maui_find_slot(m->entries, m->cap, key);
    if (slot->state == MAUI_MAP_SLOT_OCCUPIED)
    {
        maui_val_free(&slot->val);
        slot->val = val;
        return true;
    }

    char *key_copy = maui_map_strdup(key);
    if (!key_copy)
    {
        maui_val_free(&val);
        return false;
    }

    if (slot->state == MAUI_MAP_SLOT_TOMBSTONE)
    {
        m->tombstones--;
    }

    slot->key = key_copy;
    slot->val = val;
    slot->state = MAUI_MAP_SLOT_OCCUPIED;
    m->count++;
    return true;
}

static const maui_val_t *maui_map_get_const_unlocked(const maui_map_t *m, const char *key)
{
    if (!m || !m->entries || !key || m->count == 0)
    {
        return NULL;
    }
    maui_map_entry_t *slot = maui_find_slot(m->entries, m->cap, key);
    if (slot->state != MAUI_MAP_SLOT_OCCUPIED)
    {
        return NULL;
    }
    return &slot->val;
}

bool maui_map_init(maui_map_t *m, size_t initial_cap)
{
    if (!m)
    {
        return false;
    }
    if (!maui_map_mutex_init(&m->lock))
    {
        return false;
    }
    size_t cap = maui_next_pow2(initial_cap);
    m->entries = calloc(cap, sizeof(maui_map_entry_t));
    if (!m->entries)
    {
        maui_map_mutex_destroy(&m->lock);
        m->cap = 0;
        m->count = 0;
        m->tombstones = 0;
        return false;
    }
    m->cap = cap;
    m->count = 0;
    m->tombstones = 0;
    return true;
}

void maui_map_clear(maui_map_t *m)
{
    if (!m)
    {
        return;
    }
    maui_map_lock(m);
    maui_map_clear_unlocked(m);
    maui_map_unlock(m);
}

void maui_map_free(maui_map_t *m)
{
    if (!m)
    {
        return;
    }
    maui_map_lock(m);
    maui_map_clear_unlocked(m);
    free(m->entries);
    m->entries = NULL;
    m->cap = 0;
    maui_map_unlock(m);
    maui_map_mutex_destroy(&m->lock);
}

bool maui_map_set(maui_map_t *m, const char *key, maui_val_t val)
{
    if (!m || !key)
    {
        maui_val_free(&val);
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_map_set_unlocked(m, key, val);
    maui_map_unlock(m);
    return ok;
}

bool maui_map_set_bool(maui_map_t *m, const char *key, bool v)
{
    return maui_map_set(m, key, maui_val_bool(v));
}

bool maui_map_set_i32(maui_map_t *m, const char *key, i32 v)
{
    return maui_map_set(m, key, maui_val_i32(v));
}

bool maui_map_set_i64(maui_map_t *m, const char *key, i64 v)
{
    return maui_map_set(m, key, maui_val_i64(v));
}

bool maui_map_set_u32(maui_map_t *m, const char *key, u32 v)
{
    return maui_map_set(m, key, maui_val_u32(v));
}

bool maui_map_set_u64(maui_map_t *m, const char *key, u64 v)
{
    return maui_map_set(m, key, maui_val_u64(v));
}

bool maui_map_set_f64(maui_map_t *m, const char *key, f64 v)
{
    return maui_map_set(m, key, maui_val_f64(v));
}

bool maui_map_set_str(maui_map_t *m, const char *key, const char *v)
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
    return maui_map_set(m, key, val);
}

bool maui_map_set_ptr(maui_map_t *m, const char *key, void *v)
{
    return maui_map_set(m, key, maui_val_ptr(v));
}

bool maui_map_set_mac(maui_map_t *m, const char *key, const u8 mac[6])
{
    if (!mac)
    {
        return false;
    }
    return maui_map_set(m, key, maui_val_mac(mac));
}

const maui_val_t *maui_map_get_const(maui_map_t *m, const char *key)
{
    if (!m)
    {
        return NULL;
    }
    maui_map_lock(m);
    const maui_val_t *res = maui_map_get_const_unlocked(m, key);
    maui_map_unlock(m);
    return res;
}

maui_val_t *maui_map_get(maui_map_t *m, const char *key)
{
    return (maui_val_t *)maui_map_get_const(m, key);
}

bool maui_map_has(maui_map_t *m, const char *key)
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool exists = maui_map_get_const_unlocked(m, key) != NULL;
    maui_map_unlock(m);
    return exists;
}

bool maui_map_del(maui_map_t *m, const char *key)
{
    if (!m || !key)
    {
        return false;
    }
    maui_map_lock(m);
    if (!m->entries || m->count == 0)
    {
        maui_map_unlock(m);
        return false;
    }
    maui_map_entry_t *slot = maui_find_slot(m->entries, m->cap, key);
    if (slot->state != MAUI_MAP_SLOT_OCCUPIED)
    {
        maui_map_unlock(m);
        return false;
    }
    free(slot->key);
    slot->key = NULL;
    maui_val_free(&slot->val);
    slot->state = MAUI_MAP_SLOT_TOMBSTONE;
    m->count--;
    m->tombstones++;
    maui_map_unlock(m);
    return true;
}

bool maui_map_get_bool(maui_map_t *m, const char *key, bool *out)
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_val_get_bool(maui_map_get_const_unlocked(m, key), out);
    maui_map_unlock(m);
    return ok;
}

bool maui_map_get_i32(maui_map_t *m, const char *key, i32 *out)
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_val_get_i32(maui_map_get_const_unlocked(m, key), out);
    maui_map_unlock(m);
    return ok;
}

bool maui_map_get_i64(maui_map_t *m, const char *key, i64 *out)
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_val_get_i64(maui_map_get_const_unlocked(m, key), out);
    maui_map_unlock(m);
    return ok;
}

bool maui_map_get_u32(maui_map_t *m, const char *key, u32 *out)
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_val_get_u32(maui_map_get_const_unlocked(m, key), out);
    maui_map_unlock(m);
    return ok;
}

bool maui_map_get_u64(maui_map_t *m, const char *key, u64 *out)
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_val_get_u64(maui_map_get_const_unlocked(m, key), out);
    maui_map_unlock(m);
    return ok;
}

bool maui_map_get_f64(maui_map_t *m, const char *key, f64 *out)
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_val_get_f64(maui_map_get_const_unlocked(m, key), out);
    maui_map_unlock(m);
    return ok;
}

bool maui_map_get_str(maui_map_t *m, const char *key, const char **out)
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_val_get_str(maui_map_get_const_unlocked(m, key), out);
    maui_map_unlock(m);
    return ok;
}

bool maui_map_get_ptr(maui_map_t *m, const char *key, void **out)
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_val_get_ptr(maui_map_get_const_unlocked(m, key), out);
    maui_map_unlock(m);
    return ok;
}

bool maui_map_get_mac(maui_map_t *m, const char *key, u8 out[6])
{
    if (!m)
    {
        return false;
    }
    maui_map_lock(m);
    bool ok = maui_val_get_mac(maui_map_get_const_unlocked(m, key), out);
    maui_map_unlock(m);
    return ok;
}
