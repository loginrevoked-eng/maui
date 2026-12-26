CC        = gcc
CFLAGS    = -std=c11 -O2 -Wall -Wextra -Wpedantic -Ipool -Ilog -Iroute -Iarp
LDFLAGS   =
DEPFLAGS  = -MMD -MP

ifeq ($(OS),Windows_NT)
LDFLAGS  += -lbcrypt -liphlpapi -lws2_32
else
LDFLAGS  += -lpthread
endif

TARGET    = maui.exe
BUILD_DIR = build
POOL_DIR  = pool/build
LOG_DIR   = log/build
ROUTE_DIR = route/build
ARP_DIR   = arp/build

SRCS      = main.c
OBJS      = $(SRCS:%.c=$(BUILD_DIR)/%.o)
DEPS      = $(OBJS:.o=.d)

POOL_OBJS = $(POOL_DIR)/pool.o \
            $(POOL_DIR)/deser.o \
            $(POOL_DIR)/shard.o

LOG_OBJS  = $(LOG_DIR)/log.o \
            $(LOG_DIR)/platform.o

ROUTE_OBJS = $(ROUTE_DIR)/route.o \
             $(ROUTE_DIR)/pwin32.o \
             $(ROUTE_DIR)/pposix.o

ARP_OBJS   = $(ARP_DIR)/pkt.o \
             $(ARP_DIR)/brdcstwin32.o \
             $(ARP_DIR)/brdcstposix.o

.PHONY: all clean subdirs

all: $(TARGET)

$(TARGET): $(OBJS) $(POOL_OBJS) $(LOG_OBJS) $(ROUTE_OBJS) $(ARP_OBJS)
	$(CC) $(OBJS) $(POOL_OBJS) $(LOG_OBJS) $(ROUTE_OBJS) $(ARP_OBJS) $(LDFLAGS) -o $@

$(POOL_OBJS) $(LOG_OBJS) $(ROUTE_OBJS) $(ARP_OBJS): subdirs

subdirs:
	$(MAKE) -C pool
	$(MAKE) -C log
	$(MAKE) -C route
	$(MAKE) -C arp

$(BUILD_DIR)/%.o: %.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	$(MAKE) -C pool clean
	$(MAKE) -C log clean
	$(MAKE) -C route clean
	$(MAKE) -C arp clean
	rm -rf $(BUILD_DIR) $(TARGET)

-include $(DEPS)
