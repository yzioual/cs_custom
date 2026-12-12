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

int main(int ac, char** av)
{
    Options options;

    initOptions(&options);
    int parsingResult = parser(ac, av, &options);
    if(parsingResult == 0) {
        printOptions(&options);
        for(int i = 0; i < options.targetCount; i++) {
            Target target;
            if(resolveTarget(options.targets[i], &target) != 0)
                continue;
            printTarget(&target);
            // scanTarget(&options, &target);
        }
    }
    freeOptions(&options);
    return (parsingResult == -1);
}
