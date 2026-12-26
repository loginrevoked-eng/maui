CC          = gcc
CFLAGS      = -std=c11 -O2 -Wall -Wextra -Wpedantic \
              -I. -Ipool -Ilog -Iroute -Iarp -Icontainers -Ipcap -Irx -Itx
LDFLAGS     =
DEPFLAGS    = -MMD -MP

ifeq ($(OS),Windows_NT)
export NPCAP_SDK ?= C:/Users/user60/npcap/npcap-sdk-1.17
CFLAGS      += -I$(NPCAP_SDK)/Include
LDFLAGS     += -L$(NPCAP_SDK)/Lib/x64 -liphlpapi -lws2_32 -lwpcap -lbcrypt
TARGET      = maui.exe 
else
LDFLAGS     += -lpthread -lpcap
TARGET      = maui
endif

BUILD_DIR   = build

SUBDIRS     = platform pool log route arp containers pcap rx tx tests
MODULE_DIRS = platform pool log route arp containers pcap rx tx
SUBDIR_OBJS = $(wildcard $(addsuffix /build/*.o,$(MODULE_DIRS)))
TEST_OBJS   = $(wildcard tests/build/*.o)

SRCS        = main.c cfg.c mux.c
OBJS        = $(SRCS:%.c=$(BUILD_DIR)/%.o)
DEPS        = $(OBJS:.o=.d)

.PHONY: all clean subdirs

all: subdirs $(TARGET)

$(TARGET): $(OBJS) $(SUBDIR_OBJS) $(TEST_OBJS)
	$(CC) $(OBJS) $(SUBDIR_OBJS) $(TEST_OBJS) $(LDFLAGS) -o $@

subdirs:
	@for dir in $(SUBDIRS); do \
		$(MAKE) -C $$dir || exit 1; \
	done

$(BUILD_DIR)/%.o: %.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	@for dir in $(SUBDIRS); do \
		$(MAKE) -C $$dir clean; \
	done
	rm -rf $(BUILD_DIR) $(TARGET)

-include $(DEPS)
