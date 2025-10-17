#include "packet_storage.h"
#include "utils.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static StoredPacket *packet_store[MAX_PACKETS];
static int packet_count = 0;

void init_storage() {
    for(int i=0;i<MAX_PACKETS;i++) packet_store[i]=NULL;
    packet_count=0;
}

void save_packet(const StoredPacket *packet) {
    if(packet_count>=MAX_PACKETS) return;
    packet_store[packet_count] = malloc(sizeof(StoredPacket));
    *packet_store[packet_count] = *packet;
    packet_count++;
}

void free_storage() {
    for(int i=0;i<packet_count;i++) {
        free(packet_store[i]->raw_data);
        free(packet_store[i]);
        packet_store[i]=NULL;
    }
    packet_count=0;
}

int is_storage_empty() { return packet_count==0; }

void print_stored_packets() {
    if(packet_count==0) { printf("No packets in last session.\n"); return;}
    for(int i=0;i<packet_count;i++) {
        printf("Packet #%d | Length: %d\n", i+1, packet_store[i]->length);
    }
}


void print_stored_packets_summary() {
    printf("\n--- Last Session Packet Summary ---\n");
    for(int i=0;i<packet_count;i++) {
        StoredPacket *p = packet_store[i];
        
        // Display based on IP version
        if (p->decoded.ip_version == 4) {
            printf("ID: %d | Timestamp: %.6f | Length: %d bytes | Src: %s | Dst: %s | Proto: %s\n",
                   i+1, p->timestamp, p->length,
                   p->decoded.ipv4.src_ip, p->decoded.ipv4.dst_ip,
                   p->decoded.ipv4.protocol_str);
        } else if (p->decoded.ip_version == 6) {
            printf("ID: %d | Timestamp: %.6f | Length: %d bytes | Src: %s | Dst: %s | Proto: %s\n",
                   i+1, p->timestamp, p->length,
                   p->decoded.ipv6.src_ip, p->decoded.ipv6.dst_ip,
                   p->decoded.ipv6.next_header_str);
        } else if (p->decoded.eth.ether_type == 0x0806) {
            printf("ID: %d | Timestamp: %.6f | Length: %d bytes | ARP %s | Sender: %s | Target: %s\n",
                   i+1, p->timestamp, p->length,
                   p->decoded.arp.operation_str,
                   p->decoded.arp.sender_ip, p->decoded.arp.target_ip);
        } else {
            printf("ID: %d | Timestamp: %.6f | Length: %d bytes | Type: %s\n",
                   i+1, p->timestamp, p->length,
                   p->decoded.eth.ether_type_str);
        }
    }
}

void print_packet_detail(int packet_id) {
    if(packet_id<1 || packet_id>packet_count) {
        printf("Invalid Packet ID!\n");
        return;
    }
    StoredPacket *p = packet_store[packet_id-1];
    
    printf("\n");
    printf("╔════════════════════════════════════════════════════════════════════╗\n");
    printf("║              PACKET #%d - IN-DEPTH FORENSIC ANALYSIS               ║\n", packet_id);
    printf("╚════════════════════════════════════════════════════════════════════╝\n");
    
    // Use the enhanced print function for layer-by-layer analysis
    print_packet_info(&p->decoded, packet_id, p->timestamp, p->length);
    
    // Full packet hex dump
    printf("\n");
    printf("═══════════════════════════════════════════════════════════════════════\n");
    printf("FULL PACKET HEX DUMP (%d bytes total)\n", p->length);
    printf("═══════════════════════════════════════════════════════════════════════\n");
    print_hex_ascii(p->raw_data, p->length);
    printf("═══════════════════════════════════════════════════════════════════════\n");
    printf("\n");
}
