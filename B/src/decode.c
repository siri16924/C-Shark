#include "decode.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/in.h>

// Define our own IP header structure for portability
struct ip_header {
    unsigned char  ip_vhl;      /* version << 4 | header length >> 2 */
    unsigned char  ip_tos;      /* type of service */
    unsigned short ip_len;      /* total length */
    unsigned short ip_id;       /* identification */
    unsigned short ip_off;      /* fragment offset field */
    unsigned char  ip_ttl;      /* time to live */
    unsigned char  ip_p;        /* protocol */
    unsigned short ip_sum;      /* checksum */
    unsigned int   ip_src;      /* source address */
    unsigned int   ip_dst;      /* dest address */
};

#define IP_HL(ip)   (((ip)->ip_vhl) & 0x0f)
#define IP_V(ip)    (((ip)->ip_vhl) >> 4)
#define IP_RF 0x8000        /* reserved fragment flag */
#define IP_DF 0x4000        /* dont fragment flag */
#define IP_MF 0x2000        /* more fragments flag */
#define IP_OFFMASK 0x1fff   /* mask for fragmenting bits */

// IPv6 header structure
struct ip6_header {
    unsigned int   ip6_flow;    /* version, class, flow */
    unsigned short ip6_plen;    /* payload length */
    unsigned char  ip6_nxt;     /* next header */
    unsigned char  ip6_hlim;    /* hop limit */
    unsigned char  ip6_src[16]; /* source address */
    unsigned char  ip6_dst[16]; /* destination address */
};

// ARP header structure
struct arp_header {
    unsigned short ar_hrd;      /* hardware type */
    unsigned short ar_pro;      /* protocol type */
    unsigned char  ar_hln;      /* hardware address length */
    unsigned char  ar_pln;      /* protocol address length */
    unsigned short ar_op;       /* operation */
    unsigned char  ar_sha[6];   /* sender hardware address */
    unsigned char  ar_spa[4];   /* sender protocol address */
    unsigned char  ar_tha[6];   /* target hardware address */
    unsigned char  ar_tpa[4];   /* target protocol address */
};

// TCP header structure
struct tcp_header {
    unsigned short th_sport;    /* source port */
    unsigned short th_dport;    /* destination port */
    unsigned int   th_seq;      /* sequence number */
    unsigned int   th_ack;      /* acknowledgement number */
    unsigned char  th_offx2;    /* data offset, rsvd */
    unsigned char  th_flags;
    unsigned short th_win;      /* window */
    unsigned short th_sum;      /* checksum */
    unsigned short th_urp;      /* urgent pointer */
};

#define TH_OFF(th)  (((th)->th_offx2 & 0xf0) >> 4)
#define TH_FIN  0x01
#define TH_SYN  0x02
#define TH_RST  0x04
#define TH_PUSH 0x08
#define TH_ACK  0x10
#define TH_URG  0x20

// UDP header structure
struct udp_header {
    unsigned short uh_sport;    /* source port */
    unsigned short uh_dport;    /* destination port */
    unsigned short uh_ulen;     /* udp length */
    unsigned short uh_sum;      /* udp checksum */
};

// Helper function to identify port service names
void identify_port(unsigned short port, char *port_str) {
    switch (port) {
        case 20: strcpy(port_str, "FTP-DATA"); break;
        case 21: strcpy(port_str, "FTP"); break;
        case 22: strcpy(port_str, "SSH"); break;
        case 23: strcpy(port_str, "TELNET"); break;
        case 25: strcpy(port_str, "SMTP"); break;
        case 53: strcpy(port_str, "DNS"); break;
        case 67: strcpy(port_str, "DHCP-SRV"); break;
        case 68: strcpy(port_str, "DHCP-CLI"); break;
        case 80: strcpy(port_str, "HTTP"); break;
        case 110: strcpy(port_str, "POP3"); break;
        case 143: strcpy(port_str, "IMAP"); break;
        case 443: strcpy(port_str, "HTTPS"); break;
        case 3389: strcpy(port_str, "RDP"); break;
        default: snprintf(port_str, 20, "%u", port); break;
    }
}


void decode_packet(const unsigned char *raw_data, int length, PacketInfo *info) {
    memset(info, 0, sizeof(PacketInfo));
    
    if (length < 14) {
        return;  // Not enough data for Ethernet header
    }
    
    // ========== Layer 2: Ethernet ==========
    struct ether_header *eth = (struct ether_header *)raw_data;
    
    sprintf(info->eth.src_mac, "%02X:%02X:%02X:%02X:%02X:%02X",
            eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
            eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
    
    sprintf(info->eth.dst_mac, "%02X:%02X:%02X:%02X:%02X:%02X",
            eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
            eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);
    
    info->eth.ether_type = ntohs(eth->ether_type);
    
    // Identify EtherType
    switch (info->eth.ether_type) {
        case 0x0800: strcpy(info->eth.ether_type_str, "IPv4"); break;
        case 0x86DD: strcpy(info->eth.ether_type_str, "IPv6"); break;
        case 0x0806: strcpy(info->eth.ether_type_str, "ARP"); break;
        default: strcpy(info->eth.ether_type_str, "Unknown"); break;
    }
    
    int offset = 14;
    
    // ========== Layer 3: IP/ARP ==========
    if (info->eth.ether_type == 0x0800 && length >= offset + 20) {
        // IPv4
        info->ip_version = 4;
        struct ip_header *iph = (struct ip_header *)(raw_data + offset);
        
        struct in_addr src_addr, dst_addr;
        src_addr.s_addr = iph->ip_src;
        dst_addr.s_addr = iph->ip_dst;
        
        inet_ntop(AF_INET, &src_addr, info->ipv4.src_ip, sizeof(info->ipv4.src_ip));
        inet_ntop(AF_INET, &dst_addr, info->ipv4.dst_ip, sizeof(info->ipv4.dst_ip));
        
        info->ipv4.protocol = iph->ip_p;
        info->ipv4.ttl = iph->ip_ttl;
        info->ipv4.id = ntohs(iph->ip_id);
        info->ipv4.total_length = ntohs(iph->ip_len);
        info->ipv4.header_length = IP_HL(iph) * 4;
        info->ipv4.flags = ntohs(iph->ip_off);
        info->ipv4.fragment_offset = info->ipv4.flags & IP_OFFMASK;
        
        // Identify protocol
        switch (info->ipv4.protocol) {
            case 1: strcpy(info->ipv4.protocol_str, "ICMP"); break;
            case 6: strcpy(info->ipv4.protocol_str, "TCP"); break;
            case 17: strcpy(info->ipv4.protocol_str, "UDP"); break;
            default: strcpy(info->ipv4.protocol_str, "Unknown"); break;
        }
        
        offset += info->ipv4.header_length;
        info->transport_protocol = iph->ip_p;
        
    } else if (info->eth.ether_type == 0x86DD && length >= offset + 40) {
        // IPv6
        info->ip_version = 6;
        struct ip6_header *ip6h = (struct ip6_header *)(raw_data + offset);
        
        inet_ntop(AF_INET6, ip6h->ip6_src, info->ipv6.src_ip, sizeof(info->ipv6.src_ip));
        inet_ntop(AF_INET6, ip6h->ip6_dst, info->ipv6.dst_ip, sizeof(info->ipv6.dst_ip));
        
        info->ipv6.next_header = ip6h->ip6_nxt;
        info->ipv6.hop_limit = ip6h->ip6_hlim;
        
        unsigned int flow_info = ntohl(ip6h->ip6_flow);
        info->ipv6.traffic_class = (flow_info >> 20) & 0xFF;
        info->ipv6.flow_label = flow_info & 0xFFFFF;
        info->ipv6.payload_length = ntohs(ip6h->ip6_plen);
        
        // Identify next header
        switch (info->ipv6.next_header) {
            case 6: strcpy(info->ipv6.next_header_str, "TCP"); break;
            case 17: strcpy(info->ipv6.next_header_str, "UDP"); break;
            case 58: strcpy(info->ipv6.next_header_str, "ICMPv6"); break;
            default: strcpy(info->ipv6.next_header_str, "Unknown"); break;
        }
        
        offset += 40;
        info->transport_protocol = ip6h->ip6_nxt;
        
    } else if (info->eth.ether_type == 0x0806 && length >= offset + 28) {
        // ARP
        info->ip_version = 0;
        struct arp_header *arph = (struct arp_header *)(raw_data + offset);
        
        info->arp.hw_type = ntohs(arph->ar_hrd);
        info->arp.proto_type = ntohs(arph->ar_pro);
        info->arp.hw_len = arph->ar_hln;
        info->arp.proto_len = arph->ar_pln;
        info->arp.operation = ntohs(arph->ar_op);
        
        // Identify operation
        switch (info->arp.operation) {
            case 1: strcpy(info->arp.operation_str, "Request"); break;
            case 2: strcpy(info->arp.operation_str, "Reply"); break;
            default: strcpy(info->arp.operation_str, "Unknown"); break;
        }
        
        sprintf(info->arp.sender_mac, "%02X:%02X:%02X:%02X:%02X:%02X",
                arph->ar_sha[0], arph->ar_sha[1], arph->ar_sha[2],
                arph->ar_sha[3], arph->ar_sha[4], arph->ar_sha[5]);
        
        sprintf(info->arp.target_mac, "%02X:%02X:%02X:%02X:%02X:%02X",
                arph->ar_tha[0], arph->ar_tha[1], arph->ar_tha[2],
                arph->ar_tha[3], arph->ar_tha[4], arph->ar_tha[5]);
        
        sprintf(info->arp.sender_ip, "%u.%u.%u.%u",
                arph->ar_spa[0], arph->ar_spa[1], arph->ar_spa[2], arph->ar_spa[3]);
        
        sprintf(info->arp.target_ip, "%u.%u.%u.%u",
                arph->ar_tpa[0], arph->ar_tpa[1], arph->ar_tpa[2], arph->ar_tpa[3]);
        
        return;  // ARP doesn't have transport/payload layers
    }
    
    // ========== Layer 4: TCP/UDP ==========
    if (info->transport_protocol == 6 && length >= offset + 20) {
        // TCP
        struct tcp_header *tcph = (struct tcp_header *)(raw_data + offset);
        
        info->tcp.src_port = ntohs(tcph->th_sport);
        info->tcp.dst_port = ntohs(tcph->th_dport);
        info->tcp.seq_num = ntohl(tcph->th_seq);
        info->tcp.ack_num = ntohl(tcph->th_ack);
        info->tcp.header_length = TH_OFF(tcph) * 4;
        info->tcp.flags = tcph->th_flags;
        info->tcp.window_size = ntohs(tcph->th_win);
        info->tcp.checksum = ntohs(tcph->th_sum);
        
        // Decode flags
        char flags_buf[50] = "[";
        int flag_count = 0;
        if (info->tcp.flags & TH_FIN) { if (flag_count++) strcat(flags_buf, ","); strcat(flags_buf, "FIN"); }
        if (info->tcp.flags & TH_SYN) { if (flag_count++) strcat(flags_buf, ","); strcat(flags_buf, "SYN"); }
        if (info->tcp.flags & TH_RST) { if (flag_count++) strcat(flags_buf, ","); strcat(flags_buf, "RST"); }
        if (info->tcp.flags & TH_PUSH) { if (flag_count++) strcat(flags_buf, ","); strcat(flags_buf, "PSH"); }
        if (info->tcp.flags & TH_ACK) { if (flag_count++) strcat(flags_buf, ","); strcat(flags_buf, "ACK"); }
        if (info->tcp.flags & TH_URG) { if (flag_count++) strcat(flags_buf, ","); strcat(flags_buf, "URG"); }
        strcat(flags_buf, "]");
        strcpy(info->tcp.flags_str, flags_buf);
        
        // Identify ports
        identify_port(info->tcp.src_port, info->tcp.src_port_str);
        identify_port(info->tcp.dst_port, info->tcp.dst_port_str);
        
        offset += info->tcp.header_length;
        
    } else if (info->transport_protocol == 17 && length >= offset + 8) {
        // UDP
        struct udp_header *udph = (struct udp_header *)(raw_data + offset);
        
        info->udp.src_port = ntohs(udph->uh_sport);
        info->udp.dst_port = ntohs(udph->uh_dport);
        info->udp.length = ntohs(udph->uh_ulen);
        info->udp.checksum = ntohs(udph->uh_sum);
        
        // Identify ports
        identify_port(info->udp.src_port, info->udp.src_port_str);
        identify_port(info->udp.dst_port, info->udp.dst_port_str);
        
        offset += 8;
    }
    
    // ========== Layer 7: Payload ==========
    if (offset < length) {
        info->payload.length = length - offset;
        info->payload.data = (unsigned char *)(raw_data + offset);
        
        // Identify application protocol based on ports
        if (info->transport_protocol == 6) {  // TCP
            if (info->tcp.src_port == 80 || info->tcp.dst_port == 80) {
                strcpy(info->payload.protocol_name, "HTTP");
            } else if (info->tcp.src_port == 443 || info->tcp.dst_port == 443) {
                strcpy(info->payload.protocol_name, "HTTPS/TLS");
            } else if (info->tcp.src_port == 53 || info->tcp.dst_port == 53) {
                strcpy(info->payload.protocol_name, "DNS");
            } else {
                strcpy(info->payload.protocol_name, "Unknown");
            }
        } else if (info->transport_protocol == 17) {  // UDP
            if (info->udp.src_port == 53 || info->udp.dst_port == 53) {
                strcpy(info->payload.protocol_name, "DNS");
            } else if (info->udp.src_port == 67 || info->udp.dst_port == 67 ||
                       info->udp.src_port == 68 || info->udp.dst_port == 68) {
                strcpy(info->payload.protocol_name, "DHCP");
            } else {
                strcpy(info->payload.protocol_name, "Unknown");
            }
        } else {
            strcpy(info->payload.protocol_name, "Unknown");
        }
    }
}


void print_packet_info(PacketInfo *info, int packet_id, double timestamp, int total_length) {
    printf("\n-----------------------------------------\n");
    printf("Packet #%d | Timestamp: %.6f | Length: %d bytes\n", 
           packet_id, timestamp, total_length);
    
    // Layer 2: Ethernet
    printf("L2 (Ethernet): Dst MAC: %s | Src MAC: %s |\nEtherType: %s (0x%04X)\n",
           info->eth.dst_mac, info->eth.src_mac,
           info->eth.ether_type_str, info->eth.ether_type);
    
    // Layer 3: IP/ARP
    if (info->ip_version == 4) {
        // IPv4
        printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %s (%u) |\nTTL: %u\n",
               info->ipv4.src_ip, info->ipv4.dst_ip,
               info->ipv4.protocol_str, info->ipv4.protocol,
               info->ipv4.ttl);
        printf("ID: 0x%04X | Total Length: %u | Header Length: %u bytes\n",
               info->ipv4.id, info->ipv4.total_length, info->ipv4.header_length);
        
    } else if (info->ip_version == 6) {
        // IPv6
        printf("L3 (IPv6): Src IP: %s | Dst IP: %s\n", 
               info->ipv6.src_ip, info->ipv6.dst_ip);
        printf("Next Header: %s (%u) | Hop Limit: %u\n",
               info->ipv6.next_header_str, info->ipv6.next_header, info->ipv6.hop_limit);
        printf("Traffic Class: %u | Flow Label: 0x%05X | Payload Length: %u\n",
               info->ipv6.traffic_class, info->ipv6.flow_label, info->ipv6.payload_length);
        
    } else if (info->ip_version == 0 && info->eth.ether_type == 0x0806) {
        // ARP
        printf("\nL3 (ARP): Operation: %s (%u) | Sender IP: %s | Target IP: %s\n",
               info->arp.operation_str, info->arp.operation,
               info->arp.sender_ip, info->arp.target_ip);
        printf("Sender MAC: %s | Target MAC: %s\n",
               info->arp.sender_mac, info->arp.target_mac);
        printf("HW Type: %u | Proto Type: 0x%04X | HW Len: %u | Proto Len: %u\n",
               info->arp.hw_type, info->arp.proto_type, 
               info->arp.hw_len, info->arp.proto_len);
        return;  // ARP doesn't have L4/L7
    }
    
    // Layer 4: TCP/UDP
    if (info->transport_protocol == 6) {
        // TCP
        printf("L4 (TCP): Src Port: %s | Dst Port: %s | Seq: %u | Ack: %u | Flags: %s\n",
               info->tcp.src_port_str, info->tcp.dst_port_str,
               info->tcp.seq_num, info->tcp.ack_num, info->tcp.flags_str);
        printf("Window: %u | Checksum: 0x%04X | Header Length: %u bytes\n",
               info->tcp.window_size, info->tcp.checksum, info->tcp.header_length);
        
    } else if (info->transport_protocol == 17) {
        // UDP
        printf("L4 (UDP): Src Port: %s | Dst Port: %s | Length: %u | Checksum: 0x%04X\n",
               info->udp.src_port_str, info->udp.dst_port_str,
               info->udp.length, info->udp.checksum);
    }
    
    // Layer 7: Payload
    if (info->payload.length > 0) {
        printf("L7 (Payload): Identified as %s", info->payload.protocol_name);
        
        // Identify port if available
        if (info->transport_protocol == 6 && strcmp(info->tcp.dst_port_str, "HTTPS") == 0) {
            printf(" on port 443");
        } else if (info->transport_protocol == 6 && strcmp(info->tcp.dst_port_str, "HTTP") == 0) {
            printf(" on port 80");
        } else if (info->transport_protocol == 17 && strcmp(info->udp.dst_port_str, "DNS") == 0) {
            printf(" on port 53");
        } else if (info->transport_protocol == 6 && strcmp(info->tcp.src_port_str, "DNS") == 0) {
            printf(" on port 53");
        } else if (info->transport_protocol == 17 && strcmp(info->udp.src_port_str, "DNS") == 0) {
            printf(" on port 53");
        }
        
        printf(" - %d bytes\n", info->payload.length);
        
        // Hex dump (first 64 bytes)
        printf("Data (first %d bytes):\n", info->payload.length > 64 ? 64 : info->payload.length);
        int bytes_to_show = info->payload.length > 64 ? 64 : info->payload.length;
        
        for (int i = 0; i < bytes_to_show; i += 16) {
            // Hex part
            for (int j = 0; j < 16 && i + j < bytes_to_show; j++) {
                printf("%02X ", info->payload.data[i + j]);
            }
            
            // Padding if less than 16 bytes in this line
            for (int j = bytes_to_show - i; j < 16; j++) {
                printf("   ");
            }
            
            // ASCII part
            for (int j = 0; j < 16 && i + j < bytes_to_show; j++) {
                unsigned char c = info->payload.data[i + j];
                if (c >= 32 && c <= 126) {
                    printf("%c", c);
                } else {
                    printf(".");
                }
            }
            
            printf("\n");
        }
    }
}