#include "ft_nmap.h"

/*
** Unit tests for checksum() and transportChecksum(). No network, no root:
**   make test
*/

static int failures = 0;

static void expect(const char* what, unsigned got, unsigned expected)
{
    if(got != expected) {
        printf("FAIL  %s: expected 0x%04x, got 0x%04x\n", what, expected, got);
        failures++;
    }
}

/* Wikipedia's IPv4 header example. Its correct checksum is 0xB861. */
static void testIpHeader(void)
{
    uint8_t h[20] = {0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
                     0x00, 0x00, /* checksum field: 0 while computing */
                     0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7};

    uint16_t sum = checksum(h, sizeof(h));
    expect("IP header checksum", sum, 0xB861);

    uint16_t stored = htons(sum); /* how it goes into the header */
    memcpy(h + 10, &stored, 2);
    expect("byte 10 after htons", h[10], 0xB8);
    expect("byte 11 after htons", h[11], 0x61);

    expect("verify complete header", checksum(h, sizeof(h)), 0);
}

/* Odd length: the last byte is padded with a zero byte. */
static void testOddLength(void)
{
    uint8_t d[3] = {0x01, 0x02, 0x03};

    expect("odd length", checksum(d, 3), (uint16_t)~(0x0102 + 0x0300));
}

/* A 20-byte SYN segment: 43000 -> 80, seq 1, window 64240. */
static void makeSyn(uint8_t seg[20])
{
    uint8_t s[20] = {0xa7, 0xf8, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                     0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00};
    memcpy(seg, s, 20);
}

static void testTcp(void)
{
    struct in_addr src, dst, other;
    uint8_t seg[20];

    inet_pton(AF_INET, "192.168.1.10", &src);
    inet_pton(AF_INET, "93.184.216.34", &dst);
    inet_pton(AF_INET, "192.168.1.11", &other);
    makeSyn(seg);

    /* independently computed (Python, RFC 1071) for this exact segment */
    uint16_t sum = transportChecksum(src, dst, IPPROTO_TCP, seg, sizeof(seg));
    expect("TCP SYN checksum", sum, 0x151B);

    /* store it, then verify: pseudo-header + segment must sum to 0 */
    uint16_t stored = htons(sum);
    memcpy(seg + 16, &stored, 2);
    expect("verify TCP segment", transportChecksum(src, dst, IPPROTO_TCP, seg, sizeof(seg)), 0);

    /* a different source IP must break it: that's what the pseudo-header is for */
    if(transportChecksum(other, dst, IPPROTO_TCP, seg, sizeof(seg)) == 0) {
        printf("FAIL  wrong source IP still verifies\n");
        failures++;
    }
}

int main(void)
{
    testIpHeader();
    testOddLength();
    testTcp();
    if(failures == 0)
        printf("checksum: all checks passed\n");
    return (failures != 0);
}
