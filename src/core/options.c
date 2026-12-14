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
    for(int i = 0; i < options->targetCount; i++)
        free(options->targets[i]);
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
