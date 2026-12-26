#ifndef MAUI_VAL_H
#define MAUI_VAL_H

#include <stdbool.h>
#include <stdint.h>

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t  i32;
typedef int64_t  i64;
typedef double   f64;

typedef enum
{
    MAUI_VAL_NONE = 0,
    MAUI_VAL_BOOL,
    MAUI_VAL_I32,
    MAUI_VAL_I64,
    MAUI_VAL_U32,
    MAUI_VAL_U64,
    MAUI_VAL_F64,
    MAUI_VAL_STR,
    MAUI_VAL_PTR,
    MAUI_VAL_MAC
} maui_val_kind_t;

typedef struct
{
    maui_val_kind_t kind;
    union
    {
        bool b;
        i32 i32;
        i64 i64;
        u32 u32;
        u64 u64;
        f64 f64;
        char *str;
        void *ptr;
        u64 mac;
    } as;
} maui_val_t;

maui_val_t maui_val_none(void);
maui_val_t maui_val_bool(bool v);
maui_val_t maui_val_i32(i32 v);
maui_val_t maui_val_i64(i64 v);
maui_val_t maui_val_u32(u32 v);
maui_val_t maui_val_u64(u64 v);
maui_val_t maui_val_f64(f64 v);
maui_val_t maui_val_str(const char *v);
maui_val_t maui_val_ptr(void *v);
maui_val_t maui_val_mac(const u8 mac[6]);

void maui_val_set_none(maui_val_t *val);
void maui_val_set_bool(maui_val_t *val, bool v);
void maui_val_set_i32(maui_val_t *val, i32 v);
void maui_val_set_i64(maui_val_t *val, i64 v);
void maui_val_set_u32(maui_val_t *val, u32 v);
void maui_val_set_u64(maui_val_t *val, u64 v);
void maui_val_set_f64(maui_val_t *val, f64 v);
bool maui_val_set_str(maui_val_t *val, const char *v);
void maui_val_set_ptr(maui_val_t *val, void *v);
bool maui_val_set_mac(maui_val_t *val, const u8 mac[6]);

bool maui_val_get_bool(const maui_val_t *val, bool *out);
bool maui_val_get_i32(const maui_val_t *val, i32 *out);
bool maui_val_get_i64(const maui_val_t *val, i64 *out);
bool maui_val_get_u32(const maui_val_t *val, u32 *out);
bool maui_val_get_u64(const maui_val_t *val, u64 *out);
bool maui_val_get_f64(const maui_val_t *val, f64 *out);
bool maui_val_get_str(const maui_val_t *val, const char **out);
bool maui_val_get_ptr(const maui_val_t *val, void **out);
bool maui_val_get_mac(const maui_val_t *val, u8 out[6]);

bool maui_val_clone(const maui_val_t *src, maui_val_t *dst);
void maui_val_free(maui_val_t *val);

#endif
