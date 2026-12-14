/**
 * @file    scan.c
 * @brief   Batch-based port scanner with parallel workers.
 *
 *
 * Each worker owns a pcap handle and claims port batches from a shared
 * counter. All workers see every reply; each keeps only those matching
 * its own probes.
 */

#include "ft_nmap.h"

#define PSEUDO_HEADER_SIZE 12
#define MAX_SEGMENT_SIZE 64

struct pseudoHeader {
    uint32_t src;
    uint32_t dst;
    uint8_t zero;
    uint8_t protocol;
    uint16_t length;
};

uint16_t checksum(const void* data, size_t len)
{
    const uint8_t* bytes = data;
    uint32_t sum = 0;

    while(len > 1) {
        sum += (uint16_t)((bytes[0] << 8) | bytes[1]);
        bytes += 2;
        len -= 2;
    }
    if(len == 1)
        sum += (uint16_t)(bytes[0] << 8);
    while(sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

_Static_assert(sizeof(struct pseudoHeader) == PSEUDO_HEADER_SIZE, "pseudo-header must be 12 bytes");

uint16_t transportChecksum(
    struct in_addr src,
    struct in_addr dst,
    uint8_t protocol,
    const void* segment,
    size_t len)
{
    uint8_t buf[PSEUDO_HEADER_SIZE + MAX_SEGMENT_SIZE];
    struct pseudoHeader pseudo;

    if(len > MAX_SEGMENT_SIZE)
        return 0;
    pseudo.src = src.s_addr;
    pseudo.dst = dst.s_addr;
    pseudo.zero = 0;
    pseudo.protocol = protocol;
    pseudo.length = htons((uint16_t)len);
    memcpy(buf, &pseudo, PSEUDO_HEADER_SIZE);
    memcpy(buf + PSEUDO_HEADER_SIZE, segment, len);
    return checksum(buf, PSEUDO_HEADER_SIZE + len);
}

uint64_t nowMs(void)
{
    struct timeval tv;

    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000;
}
