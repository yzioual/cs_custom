/**
 * @file    main.c
 * @brief   Entry point: parses arguments, opens the raw socket, and drives the scan loop.
 */

#include "ft_nmap.h"

/**
 * @brief Resolve, scan, and print per target.
 *
 * @param sock
 * @param options
 * @param input
 * @return  A non-zero if the pipeline failed and a zero otherwise.
 */
static int runPipeline(int sock, const Options* options, const char* input)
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
    ret = scanTarget(sock, options, &target, results);
    if(ret == 0) {
        printResults(options, &target, results);
    }

    free(results);
    return ret;
}

int main(int ac, char** av)
{
    Options options;
    int socket;
    int status = 0;

    initOptions(&options);
    int parsingResult = parser(ac, av, &options);
    if(parsingResult != 0) {
        freeOptions(&options);
        return (parsingResult == -1);
    }

    socket = openRawSocket();
    if(socket < 0) {
        freeOptions(&options);
        return 1;
    }

    for(int i = 0; i < options.targetCount; i++) {
        if(i > 0) {
            printf("\n");
        }

        if(runPipeline(socket, &options, options.targets[i]) != 0)
            status = 1;
    }

    close(socket);
    freeOptions(&options);
    return status;
}
