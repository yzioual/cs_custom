#include "ft_nmap.h"

static void freeOptions(Options* o)
{
    for(int i = 0; i < o->targetCount; i++)
        free(o->targets[i]);
    free(o->targets);
}

void initOptions(Options* options)
{
    memset(options, 0, sizeof(*options));
    options->speedup = DEFAULT_SPEEDUP;
}

/*
** TEMPORARY (Step 5): sends one probe per selected scan to the FIRST port
** only, so you can watch them with tcpdump. Replaced by the real scan loop
** in Step 8.
*/
static void sendTestProbes(int sock, const Options* options, const Target* target)
{
    for(int s = 0; s < SCAN_COUNT; s++) {
        if(!options->scans[s])
            continue;
        Probe probe = {
            .scan = s,
            .src = target->source,
            .dst = target->addr,
            .srcPort = SRC_PORT_BASE + s,
            .dstPort = options->ports[0],
            .ttl = DEFAULT_TTL,
        };
        if(sendProbe(sock, &probe) == 0)
            printf("sent %-4s  %s:%d -> %s:%d\n", scanName(s), inet_ntoa(target->source), probe.srcPort, target->ip,
                probe.dstPort);
    }
}

int main(int ac, char** av)
{
    Options options;

    initOptions(&options);
    int parsingResult = parser(ac, av, &options);
    if(parsingResult == 0) {
        printOptions(&options);
        int sock = openRawSocket();
        if(sock < 0) {
            freeOptions(&options);
            return 1;
        }
        for(int i = 0; i < options.targetCount; i++) {
            Target target;
            if(resolveTarget(options.targets[i], &target) != 0)
                continue;
            printTarget(&target);
            sendTestProbes(sock, &options, &target); /* later: scanTarget(...) */
        }
        close(sock);
    }
    freeOptions(&options);
    return (parsingResult == -1);
}
