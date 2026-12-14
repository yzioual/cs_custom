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

static PortState classifyNoReply(ScanType scan)
{
    if(scan == SCAN_SYN || scan == SCAN_ACK) {
        return STATE_FILTERED;
    }

    return STATE_OPEN_FILTERED;
}

static PortState classifyTcp(ScanType scan, uint8_t flags)
{
    bool synAck = (flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK);
    bool rst = (flags & TH_RST) != 0;

    if(scan == SCAN_SYN && synAck) {
        return STATE_OPEN;
    }

    if(rst && scan == SCAN_ACK) {
        return STATE_UNFILTERED;
    }

    if(rst && scan != SCAN_UDP) {
        return STATE_CLOSED;
    }

    return STATE_UNKNOWN;
}

static PortState classifyIcmp(ScanType scan, uint8_t type, uint8_t code)
{
    if(type != ICMP_DEST_UNREACH) {
        return STATE_UNKNOWN;
    }

    if(scan == SCAN_UDP && code == ICMP_PORT_UNREACH) {
        return STATE_CLOSED;
    }

    return STATE_FILTERED;
}

/*
 * @brief   Determines what is the state of the port using ScanType and Reply we captured.
 *
 * @param   ScanType that we sent with the probe.
 * @param   Captured Reply instance.
 */
PortState classify(ScanType scan, const Reply* reply)
{
    if(!reply->received)
        return classifyNoReply(scan);

    switch(reply->protocol) {
    case IPPROTO_TCP:
        return classifyTcp(scan, reply->tcpFlags);
    case IPPROTO_UDP:
        return (scan == SCAN_UDP) ? STATE_OPEN : STATE_UNKNOWN;
    case IPPROTO_ICMP:
        return classifyIcmp(scan, reply->icmpType, reply->icmpCode);
    default:
        return STATE_UNKNOWN;
    }
}
