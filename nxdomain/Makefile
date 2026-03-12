# NXDOMAIN Flood — C engine (Linux/POSIX)
# Requires: gcc, pthread

CC = gcc
CFLAGS = -O3 -march=native -Wall -Wextra -pthread -fPIC
LDFLAGS = -pthread -shared
TARGET = nxdomain_flood.so
SRC = nxdomain_flood.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET)

.PHONY: all clean
