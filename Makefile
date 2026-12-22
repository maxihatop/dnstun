CC     ?= cc
OPTFLAGS ?= -Os
CFLAGS += $(OPTFLAGS) -std=c99 -Wall -Wextra
PREFIX ?= /usr/local
STRIP  ?= -s

dnstun: dnstun.c gen-stun-list.racss
	$(CC) $(CFLAGS) $(LDFLAGS) -o dnstun dnstun.c $(LDLIBS)

install: dnstun
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(STRIP) dnstun $(DESTDIR)$(PREFIX)/bin/dnstun

clean:
	rm -f dnstun
