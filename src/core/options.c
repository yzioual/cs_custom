/**
 * @file    options.c
 * @brief   Utilities for Options data structure.
 */

#include "ft_nmap.h"

/**
 * @brief Free the target list: every strdup'ed target, then the array itself.
 *
 *        Safe on every exit path, even before any target was added: initOptions()
 *        zeroed the struct, so targetCount is 0 and free(NULL) does nothing.
 *
 * @param options The options filled by parser() (main()'s local struct, not a global).
 * @return Nothing.
 */
void freeOptions(Options* options)
{
    if(options == NULL) {
        fprintf(stderr, "[ft_nmap] options structure is null, there is nothing to free.");
        return;
    }

    int i = -1;
    while(++i < options->targetCount) {
        free(options->targets[i]);
    }
    free(options->targets);
}

/**
 * @brief Zeroes out the whole Options structure, then sets the defaults that are not 0
 *        (speedup, timeout, ttl).
 *
 *        Ports (1-1024) and scans (all six) get their defaults later, in applyDefaults(),
 *        once the parser knows the user did not choose any.
 *
 * @param options The struct to initialize (main()'s local struct, not a global).
 * @return Nothing.
 */
void initOptions(Options* options)
{
    memset(options, 0, sizeof(*options));
    options->speedup = DEFAULT_SPEEDUP;
    options->timeout = DEFAULT_TIMEOUT;
    options->ttl = DEFAULT_TTL;
}
