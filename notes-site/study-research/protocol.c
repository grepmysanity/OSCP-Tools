/* Original teaching fixture, CC0-1.0. Compile only as the documented local lab.
 * A framed byte input passes a protocol limit of 64 but reaches an 8-byte
 * destination. FIXED adds the missing destination-bound check.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int reject(const char *reason) {
    fprintf(stderr, "REJECT %s\n", reason);
    return 65;
}

__attribute__((noinline))
static int consume_data(const unsigned char *data, size_t n) {
#ifdef FIXED
    if (n > 8) return reject("destination-limit");
#endif
    unsigned char *destination = malloc(8);
    if (!destination) return reject("allocation-failed");
    /* The deliberately vulnerable build omits n <= 8. No execution payload. */
    memcpy(destination, data, n);
    unsigned checksum = 0;
    for (size_t i = 0; i < n; ++i) checksum += destination[i];
    printf("ACCEPT bytes=%zu checksum=%u\n", n, checksum);
    free(destination);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--stall") == 0) {
        struct timespec delay = {2, 0};
        nanosleep(&delay, NULL);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--noise") == 0) {
        for (int i = 0; i < 100000; ++i) putchar('N');
        return 0;
    }
    if (argc != 1) return 64;
    unsigned char input[4096];
    size_t size = fread(input, 1, sizeof(input), stdin);
    if (ferror(stdin)) return reject("read-error");
    if (size == sizeof(input) && fgetc(stdin) != EOF) return reject("input-limit");
    if (size < 6 || memcmp(input, "HELLO\n", 6) != 0)
        return reject("handshake-required");
    size_t cursor = 6;
    if (size - cursor < 5 || memcmp(input + cursor, "DATA ", 5) != 0)
        return reject("DATA-required");
    cursor += 5;
    size_t count = 0, digits = 0;
    while (cursor < size && input[cursor] != '\n') {
        if (input[cursor] < '0' || input[cursor] > '9') return reject("decimal-required");
        count = count * 10 + (input[cursor++] - '0');
        if (++digits > 2 || count > 64) return reject("protocol-limit");
    }
    if (!digits || cursor == size) return reject("length-incomplete");
    ++cursor;
    if (size - cursor != count + 6) return reject("length-or-tail-mismatch");
    if (memcmp(input + cursor + count, "\nQUIT\n", 6) != 0)
        return reject("QUIT-required");
    return consume_data(input + cursor, count);
}
