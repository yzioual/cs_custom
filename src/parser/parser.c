#include "ft_nmap.h"

#define FILE_SEPARATORS " \t\r\n,"

#define OPT_HELP "--help"
#define OPT_IP "--ip"
#define OPT_SPEEDUP "--speedup"
#define OPT_PORTS "--ports"
#define OPT_SCAN "--scan"
#define OPT_FILE "--file"

static int addTarget(Options* options, const char* arg)
{
    char** tmp = realloc(options->targets, (options->targetCount + 1) * sizeof(char*));
    if(tmp == NULL)
        return -1;
    options->targets = tmp;
    options->targets[options->targetCount] = strdup(arg);
    if(options->targets[options->targetCount] == NULL)
        return -1;
    options->targetCount++;
    return 0;
}

static int readTargets(FILE* file, Options* options)
{
    char line[1024];

    while(fgets(line, sizeof(line), file) != NULL) {
        char* comment = strchr(line, '#');
        if(comment != NULL)
            *comment = '\0';
        char* token = strtok(line, FILE_SEPARATORS);
        while(token != NULL) {
            if(addTarget(options, token) != 0)
                return (fprintf(stderr, "[ft_nmap] allocation failed\n"), -1);
            token = strtok(NULL, FILE_SEPARATORS);
        }
    }
    if(ferror(file))
        return (fprintf(stderr, "[ft_nmap] cannot read file: %s\n", strerror(errno)), -1);
    return 0;
}

static int parseFile(const char* arg, Options* options)
{
    int before = options->targetCount;
    FILE* file = fopen(arg, "r");

    if(file == NULL)
        return (fprintf(stderr, "[ft_nmap] cannot open '%s': %s\n", arg, strerror(errno)), -1);
    int ret = readTargets(file, options);
    fclose(file);
    if(ret != 0)
        return -1;
    if(options->targetCount == before) /* empty, or only blank lines/comments */
        return (fprintf(stderr, "[ft_nmap] no targets in file '%s'\n", arg), -1);
    return 0;
}

int parseInt(const char* s, int min, int max, int* out)
{
    char* end;
    long value;

    errno = 0;
    value = strtol(s, &end, 10);
    if(end == s || *end != '\0' || errno != 0 || value < min || value > max) {
        fprintf(stderr, "[ft_nmap] '%s' must be a number between %d and %d\n", s, min, max);
        return -1;
    }
    *out = (int)value;
    return 0;
}

static bool anyScan(const Options* options)
{
    for(int i = 0; i < SCAN_COUNT; i++) {
        if(options->scans[i])
            return true;
    }
    return false;
}

static void applyDefaults(Options* options)
{
    if(!anyScan(options)) {
        for(int i = 0; i < SCAN_COUNT; i++)
            options->scans[i] = true;
    }
    if(options->portCount == 0) {
        for(int p = DEFAULT_PORT_FIRST; p <= DEFAULT_PORT_LAST; p++)
            options->ports[options->portCount++] = p;
    }
}

int parser(int ac, char** av, Options* options)
{
    if(ac < 2) {
        return (printHelp(), 1);
    }

    int i = 1;
    while(i < ac) {
        if(strcmp(av[i], OPT_HELP) == 0) {
            return (printHelp(), 1);
        } else if(strcmp(av[i], OPT_IP) == 0) {
            if(i + 1 >= ac) {
                return (fprintf(stderr, "[ft_nmap] --ip needs a value\n"), -1);
            }
            if(addTarget(options, av[++i]) != 0) {
                return -1;
            }
        } else if(strcmp(av[i], OPT_SPEEDUP) == 0) {
            if(i + 1 >= ac) {
                return (fprintf(stderr, "[ft_nmap] --speedup needs a value\n"), -1);
            }
            if(parseInt(av[++i], 0, MAX_SPEEDUP, &options->speedup) != 0) {
                return -1;
            }
        } else if(strcmp(av[i], OPT_PORTS) == 0) {
            if(i + 1 >= ac) {
                return (fprintf(stderr, "[ft_nmap] --ports needs a value\n"), -1);
            }
            if(options->portCount != 0) {
                return (fprintf(stderr, "[ft_nmap] only one --ports allowed, separate ranges with commas\n"), -1);
            }
            if(parsePorts(av[++i], options) != 0) {
                return -1;
            }
        } else if(strcmp(av[i], OPT_SCAN) == 0) {
            if(i + 1 >= ac) {
                return (fprintf(stderr, "[ft_nmap] --scan needs a value\n"), -1);
            }
            if(anyScan(options)) {
                return (fprintf(stderr, "[ft_nmap] only one --scan allowed, separate types with commas\n"), -1);
            }
            if(parseScans(av[++i], options) != 0) {
                return -1;
            }
        } else if(strcmp(av[i], OPT_FILE) == 0) {
            if(i + 1 >= ac) {
                return (fprintf(stderr, "[ft_nmap] --file needs a value\n"), -1);
            }
            if(parseFile(av[++i], options) != 0) {
                return -1;
            }
        } else {
            return (fprintf(stderr, "[ft_nmap] unknown option '%s'\n", av[i]), -1);
        }
        i++;
    }

    if(options->targetCount == 0) {
        return (fprintf(stderr, "[ft_nmap] missing target: use --ip or --file\n"), -1);
    }
    applyDefaults(options);
    return 0;
}
