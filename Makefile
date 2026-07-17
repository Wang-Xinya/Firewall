obj-m += mod_firewall.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)
USER_CC ?= gcc

.PHONY: all default clean

all default:
	$(MAKE) -C $(KDIR) M=$(PWD) modules
	$(USER_CC) -std=gnu11 -Wall -Wextra -O2 -o configure configure.c

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	$(RM) configure
