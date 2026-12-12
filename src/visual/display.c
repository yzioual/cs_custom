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
