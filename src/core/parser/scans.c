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

static const char* scantypes[SCAN_COUNT] = {
    [SCAN_SYN] = "SYN",
    [SCAN_NULL] = "NULL",
    [SCAN_ACK] = "ACK",
    [SCAN_FIN] = "FIN",
    [SCAN_XMAS] = "XMAS",
    [SCAN_UDP] = "UDP"
};

static int findScan(const char* name)
{
    for(int i = 0; i < SCAN_COUNT; i++)
        if(strcasecmp(name, scanName(i)) == 0)
            return i;
    return -1;
}

static int markScans(char* copy, Options* options)
{
    char* token = strtok(copy, ",");
    bool any = false;

    while(token != NULL) {
        int index = findScan(token);
        if(index == -1)
            return (fprintf(stderr, "[ft_nmap] unknown scan type '%s'\n", token), -1);
        options->scans[index] = true;
        any = true;
        token = strtok(NULL, ",");
    }
    if(!any)
        return (fprintf(stderr, "[ft_nmap] empty scan list\n"), -1);
    return 0;
}

const char* scanName(ScanType scan)
{
    if(scan < 0 || scan >= SCAN_COUNT)
        return "unknown";
    return scantypes[scan];
}

int parseScans(const char* arg, Options* options)
{
    char* cp_arg = strdup(arg);
    if(cp_arg == NULL) {
        return (fprintf(stderr, "[ft_nmap] strdup failed.\n"), -1);
    }

    int parsingResult = markScans(cp_arg, options);
    free(cp_arg);
    return parsingResult;
}
