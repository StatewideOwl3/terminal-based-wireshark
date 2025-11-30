# Define the name of the final executable
TARGET = cshark

# Define the C compiler and flags
CC = gcc
# -Wall and -Wextra enable common compiler warnings
# -std=c99 enforces the C99 standard (common for system programming)

# Define all source files
SRCS = main.c phase1.c phase2.c phase3.c phase4.c phase5.c ui.c

# Automatically generate the object files (.o) list from the source files
OBJS = $(SRCS:.c=.o)

# Define the required libraries
LDLIBS = -l pcap

.PHONY: all clean

# The default target: builds the executable
all: $(TARGET)

# Rule to link the object files into the final executable (cshark)
$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $(TARGET) $(LDLIBS)

# Generic rule to compile any .c file into a .o file
# $< is the first prerequisite (the .c file)
# $@ is the target (the .o file)
%.o: %.c
	$(CC) -c $< -o $@

# Rule to clean up generated files
clean:
	rm -f $(TARGET) $(OBJS)