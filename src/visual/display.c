#include "ft_nmap.h"

void printHelp(void)
{
    printf("ft_nmap [OPTIONS]\n"
           " --help				Print this help screen\n"
           " --ports     	   		ports to scan (eg: 1-10 or 1,2,3 or "
           "1,5-15)\n"
           " --ip        	   		ip addresses to scan in dot format\n"
           " --file      	   		File name containing IP addresses to "
           "scan\n"
           " --speedup   	   		[250 max] number of parallel threads "
           "to use\n"
           " --scan      	   		SYN/NULL/FIN/XMAS/ACK/UDP\n"
           " --timeout MS    		reply timeout in milliseconds (default "
           "700)\n"
           " --ttl N         		TTL of outgoing packets (1-255, "
           "default 64)\n"
           " --source-ip IP  		spoof the source address\n"
           " --dns           		show the reverse DNS name of the "
           "target\n"
           " --os            		guess the target OS from reply TTLs\n");
}

void printOptions(Options* o)
{
    printf("targets (%d):", o->targetCount);
    for(int i = 0; i < o->targetCount; i++)
        printf(" %s", o->targets[i]);

    printf("\nspeedup: %d\nscans:", o->speedup);
    for(int i = 0; i < SCAN_COUNT; i++)
        if(o->scans[i])
            printf(" %s", scanName(i));

    printf("\nports (%d):", o->portCount);
    if(o->portCount > 10) // too many to print: first and last only
        printf(" %d ... %d", o->ports[0], o->ports[o->portCount - 1]);
    else
        for(int i = 0; i < o->portCount; i++)
            printf(" %d", o->ports[i]);

    printf("\n");
}

void printTarget(const Target* t)
{
    char source[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &t->source, source, sizeof(source));
    printf("target '%s' -> %s (source: %s)\n", t->name, t->ip, source);
}

/* "SA" for SYN+ACK, "R" for RST, ... like tcpdump, "none" for no flags. */
static const char* flagsText(uint8_t flags, char* buf)
{
    const char letters[] = "FSRPAU"; /* FIN SYN RST PSH ACK URG: bits 0 to 5 */
    int n = 0;

    for(int bit = 0; bit < 6; bit++)
        if(flags & (1 << bit))
            buf[n++] = letters[bit];
    buf[n] = '\0';
    return (n ? buf : "none");
}

void printPacket(const Packet* p)
{
    char src[INET_ADDRSTRLEN];
    char dst[INET_ADDRSTRLEN];
    char flags[8];

    inet_ntop(AF_INET, &p->src, src, sizeof(src));
    inet_ntop(AF_INET, &p->dst, dst, sizeof(dst));
    if(p->protocol == IPPROTO_TCP)
        printf("  got TCP  %s:%d -> %s:%d [%s] ttl %d\n", src, p->srcPort, dst, p->dstPort,
            flagsText(p->tcpFlags, flags), p->ttl);
    else if(p->protocol == IPPROTO_UDP)
        printf("  got UDP  %s:%d -> %s:%d ttl %d\n", src, p->srcPort, dst, p->dstPort, p->ttl);
    else
        printf("  got ICMP %s -> %s type %d code %d, about %s :%d -> :%d\n", src, dst, p->icmpType, p->icmpCode,
            p->innerProtocol == IPPROTO_TCP ? "TCP" : p->innerProtocol == IPPROTO_UDP ? "UDP" : "?",
            p->innerSrcPort, p->innerDstPort);
}

const char* stateName(PortState state)
{
    static const char* names[] = {
        [STATE_UNKNOWN] = "Unknown",
        [STATE_OPEN] = "Open",
        [STATE_CLOSED] = "Closed",
        [STATE_FILTERED] = "Filtered",
        [STATE_OPEN_FILTERED] = "Open|Filtered",
        [STATE_UNFILTERED] = "Unfiltered",
    };

    if(state < STATE_UNKNOWN || state > STATE_UNFILTERED)
        return "Unknown";
    return names[state];
}
