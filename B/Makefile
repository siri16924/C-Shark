
CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -Iinclude
LDFLAGS = -lpcap

SRC = src/main.c src/capture.c src/decode.c src/filters.c src/packet_storage.c src/utils.c
OBJ = $(SRC:.c=.o)

TARGET = cshark

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJ) $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:																																													
	rm -f $(OBJ) $(TARGET)																																																																																																																																																																																														
																												