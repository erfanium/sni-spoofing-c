# Makefile for sni_spoof

CC = gcc
CFLAGS = -O2 -Wall -Wextra -pthread
LDFLAGS = -ljson-c -pthread

TARGET = sni_spoof
SRC = sni_spoof.c

.PHONY: all clean install

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f $(TARGET)

# Install json-c dependency (Debian/Ubuntu)
deps:
	sudo apt-get install -y libjson-c-dev

# Run with root (required for raw sockets)
run: $(TARGET)
	sudo ./$(TARGET)

# Set capability instead of running as root
setcap: $(TARGET)
	sudo setcap cap_net_raw+ep ./$(TARGET)
