CC ?= cc
CFLAGS ?= -O2 -g
WARNINGS = -Wall -Wextra -Wpedantic
OPENSSL_CFLAGS ?= $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS ?= $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)

.PHONY: all clean test

all: tlscheck

tlscheck: tlscheck.c
	$(CC) $(CFLAGS) $(WARNINGS) $(OPENSSL_CFLAGS) -o $@ $< $(OPENSSL_LIBS)

test: tlscheck test_tlscheck_names
	./test_tlscheck_names
	python3 test_tlscheck.py

test_tlscheck_names: test_tlscheck_names.c tlscheck.c
	$(CC) $(CFLAGS) $(WARNINGS) $(OPENSSL_CFLAGS) -o $@ $< $(OPENSSL_LIBS)

clean:
	rm -f tlscheck test_tlscheck_names
