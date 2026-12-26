#include "val.h"
#include <stdlib.h>
#include <string.h>

static char *maui_val_strdup(const char *s)
{
    if (!s)
    {
        return NULL;
    }
    size_t len = strlen(s) + 1;
    char *copy = malloc(len);
    if (copy)
    {
        memcpy(copy, s, len);
    }
    return copy;
}

static u64 maui_val_pack_mac(const u8 mac[6])
{
    return ((u64)mac[0] << 40) |
           ((u64)mac[1] << 32) |
           ((u64)mac[2] << 24) |
           ((u64)mac[3] << 16) |
           ((u64)mac[4] << 8)  |
           ((u64)mac[5]);
}

static void maui_val_unpack_mac(u64 v, u8 out[6])
{
    out[0] = (u8)(v >> 40);
    out[1] = (u8)(v >> 32);
    out[2] = (u8)(v >> 24);
    out[3] = (u8)(v >> 16);
    out[4] = (u8)(v >> 8);
    out[5] = (u8)(v);
}

maui_val_t maui_val_none(void)
{
    maui_val_t v = {0};
    v.kind = MAUI_VAL_NONE;
    return v;
}

maui_val_t maui_val_bool(bool v)
{
    maui_val_t val = {0};
    val.kind = MAUI_VAL_BOOL;
    val.as.b = v;
    return val;
}

maui_val_t maui_val_i32(i32 v)
{
    maui_val_t val = {0};
    val.kind = MAUI_VAL_I32;
    val.as.i32 = v;
    return val;
}

maui_val_t maui_val_i64(i64 v)
{
    maui_val_t val = {0};
    val.kind = MAUI_VAL_I64;
    val.as.i64 = v;
    return val;
}

maui_val_t maui_val_u32(u32 v)
{
    maui_val_t val = {0};
    val.kind = MAUI_VAL_U32;
    val.as.u32 = v;
    return val;
}

maui_val_t maui_val_u64(u64 v)
{
    maui_val_t val = {0};
    val.kind = MAUI_VAL_U64;
    val.as.u64 = v;
    return val;
}

maui_val_t maui_val_f64(f64 v)
{
    maui_val_t val = {0};
    val.kind = MAUI_VAL_F64;
    val.as.f64 = v;
    return val;
}

maui_val_t maui_val_str(const char *v)
{
    maui_val_t val = {0};
    if (!v)
    {
        val.kind = MAUI_VAL_NONE;
        return val;
    }
    char *copy = maui_val_strdup(v);
    if (!copy)
    {
        val.kind = MAUI_VAL_NONE;
        return val;
    }
    val.kind = MAUI_VAL_STR;
    val.as.str = copy;
    return val;
}

maui_val_t maui_val_ptr(void *v)
{
    maui_val_t val = {0};
    val.kind = MAUI_VAL_PTR;
    val.as.ptr = v;
    return val;
}

maui_val_t maui_val_mac(const u8 mac[6])
{
    maui_val_t val = {0};
    if (!mac)
    {
        val.kind = MAUI_VAL_NONE;
        return val;
    }
    val.kind = MAUI_VAL_MAC;
    val.as.mac = maui_val_pack_mac(mac);
    return val;
}

void maui_val_set_none(maui_val_t *val)
{
    if (!val)
    {
        return;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_NONE;
}

void maui_val_set_bool(maui_val_t *val, bool v)
{
    if (!val)
    {
        return;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_BOOL;
    val->as.b = v;
}

void maui_val_set_i32(maui_val_t *val, i32 v)
{
    if (!val)
    {
        return;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_I32;
    val->as.i32 = v;
}

void maui_val_set_i64(maui_val_t *val, i64 v)
{
    if (!val)
    {
        return;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_I64;
    val->as.i64 = v;
}

void maui_val_set_u32(maui_val_t *val, u32 v)
{
    if (!val)
    {
        return;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_U32;
    val->as.u32 = v;
}

void maui_val_set_u64(maui_val_t *val, u64 v)
{
    if (!val)
    {
        return;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_U64;
    val->as.u64 = v;
}

void maui_val_set_f64(maui_val_t *val, f64 v)
{
    if (!val)
    {
        return;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_F64;
    val->as.f64 = v;
}

bool maui_val_set_str(maui_val_t *val, const char *v)
{
    if (!val || !v)
    {
        return false;
    }
    char *copy = maui_val_strdup(v);
    if (!copy)
    {
        return false;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_STR;
    val->as.str = copy;
    return true;
}

void maui_val_set_ptr(maui_val_t *val, void *v)
{
    if (!val)
    {
        return;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_PTR;
    val->as.ptr = v;
}

bool maui_val_set_mac(maui_val_t *val, const u8 mac[6])
{
    if (!val || !mac)
    {
        return false;
    }
    maui_val_free(val);
    val->kind = MAUI_VAL_MAC;
    val->as.mac = maui_val_pack_mac(mac);
    return true;
}

bool maui_val_get_bool(const maui_val_t *val, bool *out)
{
    if (!val || val->kind != MAUI_VAL_BOOL)
    {
        return false;
    }
    if (out)
    {
        *out = val->as.b;
    }
    return true;
}

bool maui_val_get_i32(const maui_val_t *val, i32 *out)
{
    if (!val || val->kind != MAUI_VAL_I32)
    {
        return false;
    }
    if (out)
    {
        *out = val->as.i32;
    }
    return true;
}

bool maui_val_get_i64(const maui_val_t *val, i64 *out)
{
    if (!val || val->kind != MAUI_VAL_I64)
    {
        return false;
    }
    if (out)
    {
        *out = val->as.i64;
    }
    return true;
}

bool maui_val_get_u32(const maui_val_t *val, u32 *out)
{
    if (!val || val->kind != MAUI_VAL_U32)
    {
        return false;
    }
    if (out)
    {
        *out = val->as.u32;
    }
    return true;
}

bool maui_val_get_u64(const maui_val_t *val, u64 *out)
{
    if (!val || val->kind != MAUI_VAL_U64)
    {
        return false;
    }
    if (out)
    {
        *out = val->as.u64;
    }
    return true;
}

bool maui_val_get_f64(const maui_val_t *val, f64 *out)
{
    if (!val || val->kind != MAUI_VAL_F64)
    {
        return false;
    }
    if (out)
    {
        *out = val->as.f64;
    }
    return true;
}

bool maui_val_get_str(const maui_val_t *val, const char **out)
{
    if (!val || val->kind != MAUI_VAL_STR)
    {
        return false;
    }
    if (out)
    {
        *out = val->as.str;
    }
    return true;
}

bool maui_val_get_ptr(const maui_val_t *val, void **out)
{
    if (!val || val->kind != MAUI_VAL_PTR)
    {
        return false;
    }
    if (out)
    {
        *out = val->as.ptr;
    }
    return true;
}

bool maui_val_get_mac(const maui_val_t *val, u8 out[6])
{
    if (!val || val->kind != MAUI_VAL_MAC)
    {
        return false;
    }
    if (out)
    {
        maui_val_unpack_mac(val->as.mac, out);
    }
    return true;
}

bool maui_val_clone(const maui_val_t *src, maui_val_t *dst)
{
    if (!src || !dst)
    {
        return false;
    }
    if (src->kind == MAUI_VAL_STR)
    {
        char *copy = maui_val_strdup(src->as.str);
        if (!copy)
        {
            return false;
        }
        dst->kind = MAUI_VAL_STR;
        dst->as.str = copy;
        return true;
    }
    *dst = *src;
    return true;
}

void maui_val_free(maui_val_t *val)
{
    if (!val)
    {
        return;
    }
    if (val->kind == MAUI_VAL_STR)
    {
        free(val->as.str);
        val->as.str = NULL;
    }
    val->kind = MAUI_VAL_NONE;
}
