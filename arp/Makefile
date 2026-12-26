CC       ?= gcc
DEPFLAGS  = -MMD -MP

ifeq ($(OS),Windows_NT)
	NPCAP_SDK ?= ../../../npcap/npcap-sdk-1.17
	override CFLAGS += -I$(NPCAP_SDK)/Include
else
	override CFLAGS += -D_DEFAULT_SOURCE
endif

override CFLAGS += -std=c11 -O2 -Wall -Wextra -Wpedantic -I../log -I../route

BUILD_DIR = build
SRCS      = arpsw.c pkt.c brdcstwin32.c brdcstposix.c pcapux.c pcapw32.c
OBJS      = $(SRCS:%.c=$(BUILD_DIR)/%.o)
DEPS      = $(OBJS:.o=.d)

.PHONY: all clean

all: $(OBJS)

$(BUILD_DIR)/%.o: %.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
