CLANG ?= clang
BPF_CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_$(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')

all: xdp_drop.o

xdp_drop.o: xdp_drop.c
	$(CLANG) $(BPF_CFLAGS) -c xdp_drop.c -o xdp_drop.o

clean:
	rm -f xdp_drop.o
