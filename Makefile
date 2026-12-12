CLANG   ?= clang
CC      ?= gcc
BUILD   := build
ARCH    := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -Wall
CFLAGS     := -O2 -g -Wall -Wextra
LDLIBS     := -lbpf -lelf -lz

APP := execsnoop

.PHONY: all clean run

all: $(BUILD)/$(APP) $(BUILD)/$(APP).bpf.o

$(BUILD):
	mkdir -p $@

$(BUILD)/$(APP).bpf.o: src/$(APP).bpf.c src/$(APP).h | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(BUILD)/$(APP): src/$(APP).c src/$(APP).h | $(BUILD)
	$(CC) $(CFLAGS) -DBPF_OBJ='"$(abspath $(BUILD))/$(APP).bpf.o"' $< -o $@ $(LDLIBS)

run: all
	sudo ./$(BUILD)/$(APP)

clean:
	rm -rf $(BUILD)
