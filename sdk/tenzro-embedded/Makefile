# Host tests: the library against the shared signing vectors, with OpenSSL
# (3.5 or later) standing in for the device's hashes and signature checks.
CC ?= cc
CFLAGS ?= -std=c99 -Wall -Wextra -Werror -pedantic -O2
VECTORS ?= ../fixtures/signing/composite.txt

LIB = src/sign.c src/update.c src/tz_json.c
HEADERS = src/tz_json.h include/tenzro/sign.h include/tenzro/update.h port/tz_hash.h

build/vectors: $(LIB) $(HEADERS) port/hash_openssl.c port/pq_verify_openssl.c test/vectors.c
	mkdir -p build
	$(CC) $(CFLAGS) -Iinclude -Iport -Isrc $(LIB) port/hash_openssl.c port/pq_verify_openssl.c test/vectors.c -lcrypto -o $@

# The same tests on a port with no ML-DSA-65 / SLH-DSA verifier: no update document is taken.
build/vectors-absent: $(LIB) $(HEADERS) port/hash_openssl.c port/pq_verify_absent.c test/vectors.c
	mkdir -p build
	$(CC) $(CFLAGS) -Iinclude -Iport -Isrc $(LIB) port/hash_openssl.c port/pq_verify_absent.c test/vectors.c -lcrypto -o $@

test: build/vectors build/vectors-absent
	./build/vectors $(VECTORS)
	./build/vectors-absent $(VECTORS) absent

clean:
	rm -rf build

.PHONY: test clean
