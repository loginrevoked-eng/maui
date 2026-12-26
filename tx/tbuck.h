#ifndef TBUCK_H
#define TBUCK_H

#include <stdbool.h>
#include <stdint.h>

typedef struct maui_tbuck maui_tbuck_t;

maui_tbuck_t *maui_tbuck_create(uint64_t rate_pps, uint64_t burst_cap);
void          maui_tbuck_destroy(maui_tbuck_t *tb);
bool          maui_tbuck_consume_blocking(maui_tbuck_t *tb, uint64_t tokens);
void          maui_tbuck_wake(maui_tbuck_t *tb);

#endif
