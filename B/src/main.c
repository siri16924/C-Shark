#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include "types_compat.h"
#include <pcap.h>
#include "capture.h"
#include "packet_storage.h"

// Function to display available network interfaces
char* select_interface() {
    pcap_if_t *alldevs, *d;
    char errbuf[PCAP_ERRBUF_SIZE];
    int i = 0, choice;
    static char selected_device[256];

    printf("\n[C-Shark] The Command-Line Packet Predator\n");
    printf("==============================================\n");
    printf("[C-Shark] Searching for available interfaces... ");

    // Retrieve the device list
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error finding devices: %s\n", errbuf);
        return NULL;
    }

    printf("Found!\n\n");

    // Print the list
    for (d = alldevs; d != NULL; d = d->next) {
        printf("%d. %s", ++i, d->name);
        if (d->description)
            printf(" (%s)", d->description);
        printf("\n");
    }

    if (i == 0) {
        printf("No interfaces found! Make sure pcap is installed correctly.\n");
        pcap_freealldevs(alldevs);
        return NULL;
    }

    printf("\nSelect an interface to sniff (1-%d): ", i);
    scanf("%d", &choice);

    if (choice < 1 || choice > i) {
        printf("Invalid choice!\n");
        pcap_freealldevs(alldevs);
        return NULL;
    }

    // Get the selected interface
    i = 0;
    for (d = alldevs; d != NULL; d = d->next) {
        if (++i == choice) {
            strncpy(selected_device, d->name, sizeof(selected_device) - 1);
            selected_device[sizeof(selected_device) - 1] = '\0';
            break;
        }
    }

    pcap_freealldevs(alldevs);
    return selected_device;
}

int main() {
    int choice;
    char *device;

    // Device discovery and selection
    device = select_interface();
    if (device == NULL) {
        return 1;
    }

    printf("\n[C-Shark] Interface '%s' selected. What's next?\n", device);
    
    // Set the selected device for capture functions
    set_capture_device(device);
    
    init_storage();

    while (1) {
        printf("\n1. Start Sniffing (All Packets)\n");
        printf("2. Start Sniffing (With Filters)\n");
        printf("3. Inspect Last Session\n");
        printf("4. Exit C-Shark\n");
        printf("\nEnter choice: ");
        
        if (scanf("%d", &choice) != 1) {
            // Handle Ctrl+D (EOF)
            printf("\n[C-Shark] Exiting...\n");
            free_storage();
            return 0;
        }

        switch (choice) {
            case 1: 
                start_sniffing(); 
                break;
            case 2: 
                start_sniffing_with_filters(); 
                break;
            case 3: {
                if (is_storage_empty()) {
                    printf("[C-Shark] No packets captured in last session.\n");
                } else {
                    print_stored_packets_summary();
                    int pid;
                    printf("Enter Packet ID to inspect: ");
                    scanf("%d", &pid);
                    print_packet_detail(pid);
                }
                break;
            }
            case 4: 
                printf("[C-Shark] Exiting...\n");
                free_storage(); 
                return 0;
            default: 
                printf("Invalid option!\n");
        }
    }
    return 0;
}

