#ifndef DECODE_H
#define DECODE_H

// Ethernet (L2) information
typedef struct {
    char src_mac[18], dst_mac[18];
    unsigned short ether_type;
    char ether_type_str[20];  // "IPv4", "IPv6", "ARP", "Unknown"
} EthernetHeader;

// IPv4 (L3) information
typedef struct {
    char src_ip[40], dst_ip[40];
    unsigned char protocol;
    char protocol_str[10];  // "TCP", "UDP", "ICMP", "Unknown"
    unsigned char ttl;
    unsigned short id;
    unsigned short total_length;
    unsigned char header_length;
    unsigned short flags;
    unsigned char fragment_offset;
} IPv4Header;

// IPv6 (L3) information
typedef struct {
    char src_ip[40], dst_ip[40];
    unsigned char next_header;
    char next_header_str[10];  // "TCP", "UDP", etc.
    unsigned char hop_limit;
    unsigned char traffic_class;
    unsigned int flow_label;
    unsigned short payload_length;
} IPv6Header;

// ARP (L3) information
typedef struct {
    unsigned short operation;
    char operation_str[20];  // "Request", "Reply"
    char sender_mac[18];
    char sender_ip[40];
    char target_mac[18];
    char target_ip[40];
    unsigned short hw_type;
    unsigned short proto_type;
    unsigned char hw_len;
    unsigned char proto_len;
} ARPHeader;

// TCP (L4) information
typedef struct {
    unsigned short src_port, dst_port;
    char src_port_str[20], dst_port_str[20];  // "HTTP", "HTTPS", "DNS", etc.
    unsigned int seq_num;
    unsigned int ack_num;
    unsigned char header_length;
    unsigned char flags;
    char flags_str[50];  // "[SYN]", "[ACK,PSH]", etc.
    unsigned short window_size;
    unsigned short checksum;
} TCPHeader;

// UDP (L4) information
typedef struct {
    unsigned short src_port, dst_port;
    char src_port_str[20], dst_port_str[20];  // "DNS", "DHCP", etc.
    unsigned short length;
    unsigned short checksum;
} UDPHeader;

// Layer 7 / Payload information
typedef struct {
    char protocol_name[20];  // "HTTP", "HTTPS", "DNS", "Unknown"
    unsigned char *data;
    int length;
} PayloadInfo;

// Complete packet information
typedef struct {
    // Layer 2
    EthernetHeader eth;
    
    // Layer 3 (only one will be valid based on ether_type)
    int ip_version;  // 4, 6, or 0 for ARP/other
    IPv4Header ipv4;
    IPv6Header ipv6;
    ARPHeader arp;
    
    // Layer 4 (only one will be valid based on protocol)
    int transport_protocol;  // 6=TCP, 17=UDP, 0=none
    TCPHeader tcp;
    UDPHeader udp;
    
    // Layer 7
    PayloadInfo payload;
} PacketInfo;

void decode_packet(const unsigned char *raw_data, int length, PacketInfo *info);
void print_packet_info(PacketInfo *info, int packet_id, double timestamp, int total_length);

#endif