#include "utils.h"
#include <ctype.h>

void print_hex_ascii(const unsigned char *data, int length) {
    for (int i = 0; i < length; i += 16) {
        // Print offset
        printf("0x%04X:  ", i);
        
        // Print hex values
        for (int j = 0; j < 16; j++) {
            if (i + j < length) {
                printf("%02X ", data[i + j]);
            } else {
                printf("   ");  // Padding for incomplete lines
            }
            
            // Extra space in the middle for readability
            if (j == 7) {
                printf(" ");
            }
        }
        
        printf(" |");
        
        // Print ASCII representation
        for (int j = 0; j < 16 && i + j < length; j++) {
            unsigned char c = data[i + j];
            if (c >= 32 && c <= 126) {
                printf("%c", c);
            } else {
                printf(".");
            }
        }
        
        printf("|\n");
    }
}