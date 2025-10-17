#ifndef FILTERS_H
#define FILTERS_H
#include "decode.h"
#include <stdbool.h>
bool filter_packet(PacketInfo *packet, const char *filter);
#endif