obj-m += mod_firewall.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)
USER_CC ?= gcc

.PHONY: all default test clean

all default:
	$(MAKE) -C $(KDIR) M=$(PWD) modules
	$(USER_CC) -std=gnu11 -Wall -Wextra -Wpedantic -O2 \
		-o configure configure.c firewall_manager.c

test:
	$(USER_CC) -std=gnu11 -Wall -Wextra -Wpedantic -O2 \
		-o tests/test_firewall_manager \
		tests/test_firewall_manager.c firewall_manager.c
	./tests/test_firewall_manager

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	$(RM) configure tests/test_firewall_manager
