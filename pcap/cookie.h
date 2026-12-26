#ifndef MAUI_COOKIE_H
#define MAUI_COOKIE_H

#include "pkt.h"

void maui_pcap_sign_pkt(struct eth_hdr_t *eth);
int maui_pcap_check_cookie(const struct eth_hdr_t *reply);

#endif /* MAUI_COOKIE_H */
