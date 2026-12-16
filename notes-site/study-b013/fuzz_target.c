/* Original finite binary-frame parser, CC0-1.0. An assertion models a defect.
 * Format: 'BIN', uint8 body length (0..32), then exactly that many bytes.
 * Vulnerable version asserts on a valid body longer than destination capacity 8.
 * FIXED rejects that frame. No memory corruption, execution or network effect.
 */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <unistd.h>

static int parse_frame(const unsigned char *data, size_t size) {
    if (size < 4) return 1;
    if (data[0] != 'B') return 2;
    if (data[1] != 'I') return 3;
    if (data[2] != 'N') return 4;
    unsigned int length = data[3];
    if (length > 32 || size != (size_t)length + 4) return 5;
    if (length > 8) {
#ifdef FIXED
        return 6;
#else
        assert(length <= 8 && "teaching destination-capacity invariant");
#endif
    }
    unsigned int sum = 0;
    for (unsigned int i = 0; i < length; ++i) sum += data[i + 4];
    if (sum == 0) return 7;
    return 0;
}

#ifdef __AFL_HAVE_MANUAL_CONTROL
__AFL_FUZZ_INIT();
/* Preserve parser decisions under optimization. The sink never controls a
 * later input; every iteration replaces it with that input's result. */
static volatile int last_result;
int main(void) {
    __AFL_INIT();
    unsigned char *buffer = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(1000)) {
        int size = __AFL_FUZZ_TESTCASE_LEN;
        last_result = parse_frame(buffer, (size_t)size);
    }
    return 0;
}
#else
int main(void) {
    unsigned char buffer[4096];
    size_t size = fread(buffer, 1, sizeof(buffer), stdin);
    if (ferror(stdin) || !feof(stdin)) return 20;
    int result = parse_frame(buffer, size);
    printf("%s:%d\n", result == 0 ? "accepted" : "rejected", result);
    return result == 0 ? 0 : 10;
}
#endif
