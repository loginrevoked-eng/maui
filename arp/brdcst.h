#ifndef MAUI_ARP_BRDCST_H
#define MAUI_ARP_BRDCST_H

#include <stdbool.h>
#include <stdint.h>

bool maui_arp_broadcast(uint32_t addr, uint8_t mac[6]);

#endif // MAUI_ARP_BRDCST_H
