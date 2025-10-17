#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "types_compat.h"
#include <pcap.h>
#include <sys/types.h>
#include "capture.h"
#include "packet_storage.h"
#include "decode.h"

static int stop_capture = 0;
static char current_device[256] = "";
static int packet_counter = 0;

void handle_sigint(int sig) { 
    (void)sig; // Suppress unused parameter warning
    stop_capture = 1; 
}

void set_capture_device(const char *device) {
    strncpy(current_device, device, sizeof(current_device) - 1);
    current_device[sizeof(current_device) - 1] = '\0';
}

// Callback function for pcap_loop
void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    (void)user_data; // Suppress unused parameter warning
    
    packet_counter++;
    
    // Store the packet
    StoredPacket stored_pkt;
    stored_pkt.id = packet_counter;
    stored_pkt.timestamp = (double)pkthdr->ts.tv_sec + (double)pkthdr->ts.tv_usec / 1000000.0;
    stored_pkt.length = pkthdr->caplen;
    
    // Allocate and copy raw data
    stored_pkt.raw_data = (unsigned char *)malloc(pkthdr->caplen);
    if (stored_pkt.raw_data) {
        memcpy(stored_pkt.raw_data, packet, pkthdr->caplen);
        
        // Decode the packet
        decode_packet(packet, pkthdr->caplen, &stored_pkt.decoded);
        
        // Print detailed packet information (Phase 2 enhancement)
        print_packet_info(&stored_pkt.decoded, packet_counter, stored_pkt.timestamp, pkthdr->caplen);
        
        // Save to storage
        save_packet(&stored_pkt);
    }
    
    // Check if we should stop
    if (stop_capture) {
        pcap_breakloop((pcap_t *)user_data);
    }
}

void start_sniffing() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    
    if (strlen(current_device) == 0) {
        printf("[C-Shark] Error: No device selected!\n");
        return;
    }
    
    // Clear previous session's packets to prevent memory leaks
    free_storage();
    init_storage();
    
    printf("\n[C-Shark] Starting sniffing on interface '%s'...\n", current_device);
    printf("[C-Shark] Press Ctrl+C to stop capture and return to menu.\n");
    printf("==============================================\n");
    
    // Open the device for sniffing
    handle = pcap_open_live(current_device, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "[C-Shark] Error opening device %s: %s\n", current_device, errbuf);
        fprintf(stderr, "[C-Shark] Hint: Try running with 'sudo ./cshark'\n");
        return;
    }
    
    // Reset packet counter and stop flag
    packet_counter = 0;
    stop_capture = 0;
    
    // Set up signal handler for Ctrl+C
    signal(SIGINT, handle_sigint);
    
    // Start packet capture loop
    int result = pcap_loop(handle, -1, packet_handler, (u_char *)handle);
    
    if (result == -1) {
        fprintf(stderr, "[C-Shark] Error in pcap_loop: %s\n", pcap_geterr(handle));
    } else if (result == -2 || stop_capture) {
        printf("\n\n[C-Shark] Capture stopped. Total packets captured: %d\n", packet_counter);
    }
    
    // Close the session
    pcap_close(handle);
    
    // Reset stop flag
    stop_capture = 0;
}

void start_sniffing_with_filters() {
    char filter_choice[16];
    char filter_exp[256];
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct bpf_program fp;
    bpf_u_int32 net, mask;
    
    if (strlen(current_device) == 0) {
        printf("[C-Shark] Error: No device selected!\n");
        return;
    }
    
    // Clear previous session's packets to prevent memory leaks
    free_storage();
    init_storage();
    
    printf("\n[C-Shark] Available Filters:\n");
    printf("  1. HTTP   - Captures HTTP traffic (port 80)\n");
    printf("  2. HTTPS  - Captures HTTPS/TLS traffic (port 443)\n");
    printf("  3. DNS    - Captures DNS queries and responses (port 53)\n");
    printf("  4. ARP    - Captures ARP requests and replies\n");
    printf("  5. TCP    - Captures all TCP packets\n");
    printf("  6. UDP    - Captures all UDP packets\n");
    printf("\nChoose filter (HTTP, HTTPS, DNS, ARP, TCP, UDP): ");
    scanf("%15s", filter_choice);
    
    // Convert to uppercase for comparison
    for (int i = 0; filter_choice[i]; i++) {
        if (filter_choice[i] >= 'a' && filter_choice[i] <= 'z') {
            filter_choice[i] = filter_choice[i] - 'a' + 'A';
        }
    }
    
    // Build BPF filter expression based on user choice
    if (strcmp(filter_choice, "HTTP") == 0) {
        strcpy(filter_exp, "tcp port 80");
    } else if (strcmp(filter_choice, "HTTPS") == 0) {
        strcpy(filter_exp, "tcp port 443");
    } else if (strcmp(filter_choice, "DNS") == 0) {
        strcpy(filter_exp, "port 53");
    } else if (strcmp(filter_choice, "ARP") == 0) {
        strcpy(filter_exp, "arp");
    } else if (strcmp(filter_choice, "TCP") == 0) {
        strcpy(filter_exp, "tcp");
    } else if (strcmp(filter_choice, "UDP") == 0) {
        strcpy(filter_exp, "udp");
    } else {
        printf("[C-Shark] Invalid filter choice: %s\n", filter_choice);
        printf("[C-Shark] Please choose from: HTTP, HTTPS, DNS, ARP, TCP, UDP\n");
        return;
    }
    
    printf("\n[C-Shark] Starting filtered sniffing on interface '%s'...\n", current_device);
    printf("[C-Shark] Filter: %s (BPF: '%s')\n", filter_choice, filter_exp);
    printf("[C-Shark] Press Ctrl+C to stop capture and return to menu.\n");
    printf("==============================================\n");
    
    // Get network number and mask
    if (pcap_lookupnet(current_device, &net, &mask, errbuf) == -1) {
        fprintf(stderr, "[C-Shark] Warning: Can't get netmask for device %s: %s\n", 
                current_device, errbuf);
        net = 0;
        mask = 0;
    }
    
    // Open the device for sniffing
    handle = pcap_open_live(current_device, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "[C-Shark] Error opening device %s: %s\n", current_device, errbuf);
        fprintf(stderr, "[C-Shark] Hint: Try running with 'sudo ./cshark'\n");
        return;
    }
    
    // Compile the filter expression
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "[C-Shark] Error compiling filter '%s': %s\n", 
                filter_exp, pcap_geterr(handle));
        pcap_close(handle);
        return;
    }
    
    // Apply the compiled filter
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "[C-Shark] Error setting filter '%s': %s\n", 
                filter_exp, pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return;
    }
    
    // Free the compiled filter
    pcap_freecode(&fp);
    
    // Reset packet counter and stop flag
    packet_counter = 0;
    stop_capture = 0;
    
    // Set up signal handler for Ctrl+C
    signal(SIGINT, handle_sigint);
    
    // Start packet capture loop
    int result = pcap_loop(handle, -1, packet_handler, (u_char *)handle);
    
    if (result == -1) {
        fprintf(stderr, "[C-Shark] Error in pcap_loop: %s\n", pcap_geterr(handle));
    } else if (result == -2 || stop_capture) {
        printf("\n\n[C-Shark] Filtered capture stopped. Total %s packets captured: %d\n", 
               filter_choice, packet_counter);
    }
    
    // Close the session
    pcap_close(handle);
    
    // Reset stop flag
    stop_capture = 0;
}