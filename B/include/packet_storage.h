#ifndef PACKET_STORAGE_H
#define PACKET_STORAGE_H
#include "decode.h"
#define MAX_PACKETS 10000

typedef struct {
    int id;
    double timestamp;
    int length;
    unsigned char *raw_data;
    PacketInfo decoded;
} StoredPacket;

void init_storage();
void save_packet(const StoredPacket *packet);
void free_storage();
int is_storage_empty();
void print_stored_packets();
void print_stored_packets_summary();
void print_packet_detail(int packet_id);

#endif

