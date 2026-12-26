CC       ?= gcc
CFLAGS   ?= -D_DEFAULT_SOURCE -std=c11 -O2 -Wall -Wextra -Wpedantic -I../arp
DEPFLAGS  = -MMD -MP

BUILD_DIR = build
ifeq ($(OS),Windows_NT)
PLAT_SRC  = pwin32.c
else
PLAT_SRC  = pposix.c
CFLAGS   += -D_POSIX_C_SOURCE=200809L
endif

SRCS      = route.c $(PLAT_SRC)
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
