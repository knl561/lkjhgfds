# Compiler settings
CC=gcc
CFLAGS=-g -Wall -Wextra -pedantic -std=gnu11
LDFLAGS=-lpthread -lm

# Targets
TARGET=peer
OBJS=peer.o common.o compsys_helpers.o sha256.o

# Default target
all: $(TARGET)

# Linking
$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

# Compilation rules
%.o: %.c %.h
	$(CC) $(CFLAGS) -c $< -o $@

# Special rules for files without headers
common.o: common.c
	$(CC) $(CFLAGS) -c $< -o $@

compsys_helpers.o: compsys_helpers.c
	$(CC) $(CFLAGS) -c $< -o $@

sha256.o: sha256.c
	$(CC) $(CFLAGS) -c $< -o $@

#peer_protocol.o: peer_protocol.c
#	$(CC) $(CFLAGS) -c $< -o $@

# Clean and rebuild
clean:
	rm -rf *.o $(TARGET) vgcore*

rebuild: clean all

# Create source archive
zip: ../../src.zip

../../src.zip:
	make clean
	cd ../.. && zip -r handout/src.zip handout/src/Makefile handout/src/*.c handout/src/*.h handout/python/*.py handout/python/*/*.py

.PHONY: all clean rebuild zip
