# Build sentinel_kmi.ko against a prepared Android GKI KMI kernel tree.
# Example:
#   make KDIR=/path/to/android12-5.10-out ARCH=arm64 LLVM=1

KDIR ?=
ARCH ?= arm64
LLVM ?= 1

all:
	@if [ -z "$(KDIR)" ]; then \
		echo "Error: set KDIR=/path/to/prepared-gki-kernel-tree"; \
		exit 1; \
	fi
	$(MAKE) -C $(KDIR) M=$(CURDIR) ARCH=$(ARCH) LLVM=$(LLVM) modules

clean:
	@if [ -n "$(KDIR)" ]; then \
		$(MAKE) -C $(KDIR) M=$(CURDIR) clean; \
	fi
