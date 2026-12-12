#include "ft_nmap.h"

/*
** Checks every cell of the classification table with fake replies.
** No network, no root:  make test
*/

static const Reply R_NONE = {.received = false};
static const Reply R_SYNACK = {.received = true, .protocol = IPPROTO_TCP, .tcpFlags = TH_SYN | TH_ACK};
static const Reply R_RST = {.received = true, .protocol = IPPROTO_TCP, .tcpFlags = TH_RST};
static const Reply R_RSTACK = {.received = true, .protocol = IPPROTO_TCP, .tcpFlags = TH_RST | TH_ACK};
static const Reply R_UDP = {.received = true, .protocol = IPPROTO_UDP};
static const Reply R_ICMP_PORT = {.received = true, .protocol = IPPROTO_ICMP, .icmpType = 3, .icmpCode = 3};
static const Reply R_ICMP_ADMIN = {.received = true, .protocol = IPPROTO_ICMP, .icmpType = 3, .icmpCode = 13};
static const Reply R_ICMP_HOST = {.received = true, .protocol = IPPROTO_ICMP, .icmpType = 3, .icmpCode = 1};
static const Reply R_ICMP_ECHO = {.received = true, .protocol = IPPROTO_ICMP, .icmpType = 0, .icmpCode = 0};

static const char* stateName(PortState s)
{
    static const char* names[] = {"Unknown", "Open", "Closed", "Filtered", "Open|Filtered", "Unfiltered"};
    return names[s];
}

static int failures = 0;

static void check(ScanType scan, const char* replyName, const Reply* reply, PortState expected)
{
    PortState got = classifyReply(scan, reply);

    if(got != expected) {
        printf("FAIL  %-4s + %-10s: expected %s, got %s\n", scanName(scan), replyName, stateName(expected),
            stateName(got));
        failures++;
    }
}

int main(void)
{
    /* SYN */
    check(SCAN_SYN, "SYN/ACK", &R_SYNACK, STATE_OPEN);
    check(SCAN_SYN, "RST", &R_RST, STATE_CLOSED);
    check(SCAN_SYN, "RST/ACK", &R_RSTACK, STATE_CLOSED);
    check(SCAN_SYN, "ICMP 3/3", &R_ICMP_PORT, STATE_FILTERED);
    check(SCAN_SYN, "ICMP 3/13", &R_ICMP_ADMIN, STATE_FILTERED);
    check(SCAN_SYN, "nothing", &R_NONE, STATE_FILTERED);
    check(SCAN_SYN, "UDP", &R_UDP, STATE_UNKNOWN);

    /* NULL, FIN, XMAS: same rules */
    ScanType stealth[] = {SCAN_NULL, SCAN_FIN, SCAN_XMAS};
    for(int i = 0; i < 3; i++) {
        check(stealth[i], "RST", &R_RST, STATE_CLOSED);
        check(stealth[i], "RST/ACK", &R_RSTACK, STATE_CLOSED);
        check(stealth[i], "ICMP 3/3", &R_ICMP_PORT, STATE_FILTERED);
        check(stealth[i], "ICMP 3/1", &R_ICMP_HOST, STATE_FILTERED);
        check(stealth[i], "nothing", &R_NONE, STATE_OPEN_FILTERED);
        check(stealth[i], "SYN/ACK", &R_SYNACK, STATE_UNKNOWN);
    }

    /* ACK */
    check(SCAN_ACK, "RST", &R_RST, STATE_UNFILTERED);
    check(SCAN_ACK, "ICMP 3/13", &R_ICMP_ADMIN, STATE_FILTERED);
    check(SCAN_ACK, "nothing", &R_NONE, STATE_FILTERED);

    /* UDP */
    check(SCAN_UDP, "UDP", &R_UDP, STATE_OPEN);
    check(SCAN_UDP, "ICMP 3/3", &R_ICMP_PORT, STATE_CLOSED);
    check(SCAN_UDP, "ICMP 3/13", &R_ICMP_ADMIN, STATE_FILTERED);
    check(SCAN_UDP, "ICMP 3/1", &R_ICMP_HOST, STATE_FILTERED);
    check(SCAN_UDP, "nothing", &R_NONE, STATE_OPEN_FILTERED);
    check(SCAN_UDP, "RST", &R_RST, STATE_UNKNOWN);

    /* not an "unreachable" error at all */
    check(SCAN_UDP, "ICMP echo", &R_ICMP_ECHO, STATE_UNKNOWN);

    if(failures == 0)
        printf("classifyReply: all checks passed\n");
    return (failures != 0);
}
