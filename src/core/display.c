/**
 * @file    display.c
 * @brief   Everything printed on stdout: help screen, scan configuration, results tables
 *          (service names, one conclusion per port, --dns and --os lines).
 *          Errors are not printed here: each function prints its own on stderr.
 */

#include "ft_nmap.h"

/* ---- private API ---- */

#define RESULTS_WIDTH 40
#define TABLE_WIDTH (8 + 1 + 28 + 1 + RESULTS_WIDTH + 1 + 13)

static const char* serviceName(const Options* options, int port)
{
    bool onlyUdp = options->scans[SCAN_UDP];
    const char* first;
    struct servent* service;

    for(int s = 0; s < SCAN_UDP; s++)
        if(options->scans[s])
            onlyUdp = false;
    first = (onlyUdp ? "udp" : "tcp");
    service = getservbyport(htons(port), first);
    if(service == NULL)
        service = getservbyport(htons(port), onlyUdp ? "tcp" : "udp");
    return (service ? service->s_name : "Unassigned");
}

static PortState conclusion(const Options* options, const PortResult* result)
{
    static const PortState priority[] = {
        STATE_OPEN,
        STATE_CLOSED,
        STATE_FILTERED,
        STATE_OPEN_FILTERED,
        STATE_UNFILTERED,
    };

    for(size_t i = 0; i < sizeof(priority) / sizeof(priority[0]); i++)
        for(int s = 0; s < SCAN_COUNT; s++)
            if(options->scans[s] && result->states[s] == priority[i])
                return priority[i];
    return STATE_UNKNOWN;
}

static int resultLines(const Options* options, const PortResult* result,
    char lines[SCAN_COUNT][RESULTS_WIDTH + 1])
{
    char token[32];
    int n = 0;
    size_t used = 0;

    lines[0][0] = '\0';
    for(int s = 0; s < SCAN_COUNT; s++) {
        if(!options->scans[s])
            continue;
        snprintf(token, sizeof(token), "%s(%s)", scanName(s), stateName(result->states[s]));
        if(used > 0 && used + 1 + strlen(token) > RESULTS_WIDTH) {
            lines[++n][0] = '\0';
            used = 0;
        }
        used += (size_t)snprintf(lines[n] + used, RESULTS_WIDTH + 1 - used, "%s%s", used ? " " : "", token);
    }
    return n + 1;
}

static void printPort(const Options* options, const PortResult* result, PortState verdict)
{
    char lines[SCAN_COUNT][RESULTS_WIDTH + 1];
    int n = resultLines(options, result, lines);

    for(int i = 0; i < n; i++) {
        if(i == 0)
            printf("%-8d %-28.28s ", result->port, serviceName(options, result->port));
        else
            printf("%-8s %-28s ", "", "");
        if(i == n - 1)
            printf("%-*s %s\n", RESULTS_WIDTH, lines[i], stateName(verdict));
        else
            printf("%s\n", lines[i]);
    }
}

static void printHeader(void)
{
    printf("%-8s %-28s %-*s %s\n", "Port", "Service Name (if applicable)", RESULTS_WIDTH, "Results",
        "Conclusion");
    for(int i = 0; i < TABLE_WIDTH; i++)
        putchar('-');
    putchar('\n');
}

static int printTable(const Options* options, const PortResult* results, bool open)
{
    int printed = 0;

    for(int i = 0; i < options->portCount; i++) {
        PortState verdict = conclusion(options, &results[i]);

        if((verdict == STATE_OPEN) != open)
            continue;
        if(printed++ == 0)
            printHeader();
        printPort(options, &results[i], verdict);
    }
    return printed;
}

static void printOsGuess(const Options* options, const PortResult* results)
{
    int ttl = 0;
    int initial;
    const char* os;

    for(int i = 0; i < options->portCount && ttl == 0; i++)
        ttl = results[i].ttl;
    if(ttl == 0) {
        printf("OS guess: unknown (no reply from the target to read a TTL from)\n");
        return;
    }
    if(ttl <= 64)
        initial = 64, os = "Linux / Unix / macOS";
    else if(ttl <= 128)
        initial = 128, os = "Windows";
    else
        initial = 255, os = "network device (router, firewall) or Solaris";
    printf("OS guess: %s (reply TTL %d, starts at %d, ~%d hops away)\n", os, ttl, initial,
        initial - ttl);
}

/* ---- public API ---- */

void printResults(const Options* options, const Target* target, const PortResult* results)
{
    char host[NI_MAXHOST];

    printf("IP address: %s\n", target->ip);
    if(options->dns)
        printf("rDNS record: %s\n", reverseDns(target->addr, host, sizeof(host)) ? host : "none");
    if(options->os)
        printOsGuess(options, results);
    printf("Open ports:\n");
    if(printTable(options, results, true) == 0)
        printf("No open ports found\n");
    printf("\nClosed/Filtered/Unfiltered ports:\n");
    if(printTable(options, results, false) == 0)
        printf("None\n");
}

void printHelp(void)
{
    printf("Help Screen\n"
           "ft_nmap [OPTIONS]\n"
           " --help           Print this help screen\n"
           " --ports          ports to scan (eg: 1-10 or 1,2,3 or 1,5-15)\n"
           " --ip             ip addresses to scan in dot format\n"
           " --file           File name containing IP addresses to scan\n"
           " --speedup        [250 max] number of parallel threads to use\n"
           " --scan           SYN/NULL/FIN/XMAS/ACK/UDP\n"
           "Bonus:\n"
           " --timeout MS     reply timeout of a batch in ms (1-60000, default 700)\n"
           " --ttl N          TTL of the packets we send (1-255, default 64)\n"
           " --source-ip IP   spoof the source address (replies go to IP, not to us)\n"
           " --dns            show the reverse DNS name of each target\n"
           " --os             guess the target's OS from the TTL of its replies\n");
}

void printConfig(const Options* options, const Target* target)
{
    char source[INET_ADDRSTRLEN];

    printf("Scan Configurations\n");
    printf("Target Ip-Address : %s", target->ip);
    if(strcmp(target->name, target->ip) != 0)
        printf(" (%s)", target->name);
    printf("\nNo of Ports to scan : %d\n", options->portCount);
    printf("Scans to be performed :");
    for(int s = 0; s < SCAN_COUNT; s++)
        if(options->scans[s])
            printf(" %s", scanName(s));
    printf("\nNo of threads : %d\n", options->speedup);
    if(options->timeout != DEFAULT_TIMEOUT)
        printf("Timeout : %d ms\n", options->timeout);
    if(options->ttl != DEFAULT_TTL)
        printf("TTL : %d\n", options->ttl);
    if(options->spoof) {
        inet_ntop(AF_INET, &options->sourceIp, source, sizeof(source));
        printf("Spoofed source : %s\n", source);
    }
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
