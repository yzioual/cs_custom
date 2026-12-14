/**
 * @file    classify.c
 * @brief   Turn the reply to one probe (or its absence) into a port state, following nmap's rules.
 *          Pure functions: no network, easy to test with hand-made Replies.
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

/**
 * @brief   Determines the state of the port from the scan we sent and the Reply we captured.
 *
 *          No reply is a result too: Filtered for SYN/ACK, Open|Filtered for NULL/FIN/XMAS/UDP.
 *
 * @param   scan   The scan type of the probe.
 * @param   reply  What came back for it (reply->received is false if nothing did).
 * @return  The port state for this scan; STATE_UNKNOWN for a reply that makes no sense.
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
