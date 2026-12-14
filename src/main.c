/**
 * @file    main.c
 * @brief   Entry point: parses arguments, opens the raw socket, and drives the scan loop.
 */

#include "ft_nmap.h"

/**
 * @brief Resolve, scan and print ONE target.
 *
 *        The results table is allocated per target (calloc: every state starts as
 *        STATE_UNKNOWN) and freed whether the scan worked or not.
 *
 * @param skt       The raw socket, opened once in main() and shared by every target.
 * @param options   The parsed options (main()'s local struct, read-only here).
 * @param input     One target as the user gave it: an IPv4 address or a hostname.
 * @return          0 on success, -1 if the target could not be resolved or scanned.
 */
static int runPipeline(int skt, const Options* options, const char* input)
{
    Target target;
    PortResult* results;
    int ret;

    if(resolveTarget(input, &target) != 0) {
        return -1;
    }

    if(options->spoof) {
        target.source = options->sourceIp;
    }

    results = calloc((size_t)options->portCount, sizeof(*results));
    if(results == NULL) {
        return (fprintf(stderr, "[ft_nmap] allocation failed\n"), -1);
    }

    printConfig(options, &target);
    ret = scanTarget(skt, options, &target, results);
    if(ret == 0) {
        printResults(options, &target, results);
    }

    free(results);
    return ret;
}

/**
 * @brief Parse the arguments, open the raw socket once, then scan every target in turn.
 *
 *        The socket is opened AFTER parsing, so --help and argument errors work without
 *        root. A target that fails does not stop the others.
 *
 * @return 0 if help was shown or every target was scanned; 1 for bad arguments,
 *         no root, or a target that failed.
 */
int main(int ac, char** av)
{
    Options options;
    int skt;
    int status = 0;

    initOptions(&options);
    int parsingResult = parser(ac, av, &options);
    if(parsingResult != 0) {
        freeOptions(&options);
        return (parsingResult == -1);
    }

    skt = openRawSocket();
    if(skt < 0) {
        freeOptions(&options);
        return 1;
    }

    int i = -1;
    while(++i < options.targetCount) {
        if(i > 0) {
            printf("\n");
        }

        if(runPipeline(skt, &options, options.targets[i]) != 0)
            status = 1;
    }

    close(skt);
    freeOptions(&options);
    return status;
}
