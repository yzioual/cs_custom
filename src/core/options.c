/**
 * @file    options.c
 * @brief   Utilities for Options data structure.
 */

#include "ft_nmap.h"

/**
 * @brief Free the memory allocated to options->targets.
 *
 * @param options The only global instance that is used throughout the program.
 * @return
 */
void freeOptions(Options* options)
{
    if(options == NULL) {
        fprintf(stderr, "[ft_nmap] options structure is null, there is nothing to freee.");
        return;
    }

    int i = -1;
    while(++i < options->targetCount) {
        free(options->targets[i]);
    }
    free(options->targets);
}

/**
 * @brief Zeroes out the whole Options structure.
 *
 * @param options The only global instance that is used throughout the program.
 * @return
 */
void initOptions(Options* options)
{
    memset(options, 0, sizeof(*options));
    options->speedup = DEFAULT_SPEEDUP;
    options->timeout = DEFAULT_TIMEOUT;
    options->ttl = DEFAULT_TTL;
}
