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

static void scanFirstPort(int sock, const Options* options, const Target* target)
{
    Probe probes[SCAN_COUNT];
    Reply replies[SCAN_COUNT];
    int count = 0;
    pcap_t* capture = openCapture(target);

    if(capture == NULL)
        return;
    for(int s = 0; s < SCAN_COUNT; s++) {
        if(!options->scans[s])
            continue;
        probes[count] = (Probe) {
            .scan = s,
            .src = target->source,
            .dst = target->addr,
            .srcPort = SRC_PORT_BASE + s,
            .dstPort = options->ports[0],
            .ttl = DEFAULT_TTL,
        };
        if(sendProbe(sock, &probes[count]) == 0)
            count++;
    }
    uint64_t start = nowMs();
    if(waitForReplies(capture, probes, replies, count, DEFAULT_TIMEOUT) == 0) {
        printf("port %d (replies collected in %llu ms):\n", options->ports[0],
            (unsigned long long)(nowMs() - start));
        for(int i = 0; i < count; i++)
            printf("  %-4s %s\n", scanName(probes[i].scan),
                stateName(classifyReply(probes[i].scan, &replies[i])));
    }
    pcap_close(capture);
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
            scanFirstPort(sock, &options, &target); /* later: scanTarget(...) */
        }
        close(sock);
    }
    freeOptions(&options);
    return (parsingResult == -1);
}
