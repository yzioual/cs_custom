/**
 * @file    parser.c
 * @brief   Command-line parsing: walks argv, fills Options, reads the targets of --file.
 *          The --ports and --scan values are parsed in ports.c and scans.c.
 */

#include "ft_nmap.h"

#define FILE_SEPARATORS " \t\r\n,"

#define OPT_HELP "--help"
#define OPT_IP "--ip"
#define OPT_SPEEDUP "--speedup"
#define OPT_PORTS "--ports"
#define OPT_SCAN "--scan"
#define OPT_FILE "--file"
#define OPT_PORT "--port"
#define OPT_TIMEOUT "--timeout"
#define OPT_TTL "--ttl"
#define OPT_SOURCE_IP "--source-ip"
#define OPT_DNS "--dns"
#define OPT_OS "--os"

static int addTarget(Options* options, const char* arg)
{
	char** tmp = realloc(options->targets, (options->targetCount + 1) * sizeof(char*));
	if(tmp == NULL) {
		return -1;
	}
	options->targets = tmp;
	options->targets[options->targetCount] = strdup(arg);
	if(options->targets[options->targetCount] == NULL) {
		return -1;
	}
	options->targetCount++;
	return 0;
}

/* Adds every target of one line. The line is modified by strtok. */
static int addLineTargets(char* line, Options* options)
{
	char* comment = strchr(line, '#');

	if(comment != NULL) {
		*comment = '\0';
	}
	for(char* token = strtok(line, FILE_SEPARATORS); token != NULL; token = strtok(NULL, FILE_SEPARATORS)) {
		if(addTarget(options, token) != 0) {
			return (fprintf(stderr, "[ft_nmap] allocation failed\n"), -1);
		}
	}
	return 0;
}

static int readTargets(FILE* file, Options* options)
{
	char* line = NULL;
	size_t size = 0;
	int ret = 0;

	/* getline: a line cut by a fixed buffer would also cut an address in two */
	while(ret == 0 && getline(&line, &size, file) != -1) {
		ret = addLineTargets(line, options);
	}
	if(ret == 0 && !feof(file)) {
		fprintf(stderr, "[ft_nmap] cannot read file: %s\n", strerror(errno));
		ret = -1;
	}
	free(line);
	return ret;
}

static int parseFile(const char* arg, Options* options)
{
	int before = options->targetCount;
	FILE* file = fopen(arg, "r");

	if(file == NULL) {
		return (fprintf(stderr, "[ft_nmap] cannot open '%s': %s\n", arg, strerror(errno)), -1);
	}
	int ret = readTargets(file, options);
	fclose(file);
	if(ret != 0) {
		return -1;
	}
	if(options->targetCount == before) { /* empty, or only blank lines/comments */
		return (fprintf(stderr, "[ft_nmap] no targets in file '%s'\n", arg), -1);
	}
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
		if(options->scans[i]) {
			return true;
		}
	}
	return false;
}

static void applyDefaults(Options* options)
{
	if(!anyScan(options)) {
		for(int i = 0; i < SCAN_COUNT; i++) {
			options->scans[i] = true;
		}
	}
	if(options->portCount == 0) {
		for(int p = DEFAULT_PORT_FIRST; p <= DEFAULT_PORT_LAST; p++) {
			options->ports[options->portCount++] = p;
		}
	}
}

/* The value after option av[*i], or NULL (with an error) if there is none. */
static const char* takeValue(int ac, char** av, int* i)
{
	if(*i + 1 >= ac) {
		fprintf(stderr, "[ft_nmap] %s needs a value\n", av[*i]);
		return NULL;
	}
	return av[++*i];
}

/* --scan takes every word up to the next option: "--scan SYN NULL" is "--scan SYN,NULL". */
static int parseScanWords(const char* value, int ac, char** av, int* i, Options* options)
{
	if(parseScans(value, options) != 0) {
		return -1;
	}
	while(*i + 1 < ac && av[*i + 1][0] != '-') {
		if(parseScans(av[++*i], options) != 0) {
			return -1;
		}
	}
	return 0;
}

static int parseSourceIp(const char* value, Options* options)
{
	if(inet_pton(AF_INET, value, &options->sourceIp) != 1) {
		return (fprintf(stderr, "[ft_nmap] --source-ip: '%s' is not an IPv4 address\n", value), -1);
	}
	options->spoof = true;
	return 0;
}

/* One option at av[*i] (and its value). 0: ok, 1: --help, -1: error. */
static int parseOption(int ac, char** av, int* i, Options* options)
{
	const char* opt = av[*i];
	const char* value;

	if(strcmp(opt, OPT_HELP) == 0) {
		return (printHelp(), 1);
	}
	if(strcmp(opt, OPT_DNS) == 0) {
		return (options->dns = true, 0);
	}
	if(strcmp(opt, OPT_OS) == 0) {
		return (options->os = true, 0);
	}
	if((strcmp(opt, OPT_PORTS) == 0 || strcmp(opt, OPT_PORT) == 0) && options->portCount != 0) {
		return (fprintf(stderr, "[ft_nmap] only one --ports allowed, separate ranges with commas\n"), -1);
	}

	bool known = strcmp(opt, OPT_IP) == 0 || strcmp(opt, OPT_FILE) == 0 || strcmp(opt, OPT_SPEEDUP) == 0
		|| strcmp(opt, OPT_PORTS) == 0 || strcmp(opt, OPT_PORT) == 0 || strcmp(opt, OPT_SCAN) == 0
		|| strcmp(opt, OPT_TIMEOUT) == 0 || strcmp(opt, OPT_TTL) == 0 || strcmp(opt, OPT_SOURCE_IP) == 0;
	if(!known) {
		return (fprintf(stderr, "[ft_nmap] unknown option '%s' (see --help)\n", opt), -1);
	}
	if((value = takeValue(ac, av, i)) == NULL) {
		return -1;
	}

	if(strcmp(opt, OPT_IP) == 0) {
		return (addTarget(options, value) == 0 ? 0 : (fprintf(stderr, "[ft_nmap] allocation failed\n"), -1));
	}
	if(strcmp(opt, OPT_FILE) == 0) {
		return parseFile(value, options);
	}
	if(strcmp(opt, OPT_SPEEDUP) == 0) {
		return parseInt(value, 0, MAX_SPEEDUP, &options->speedup);
	}
	if(strcmp(opt, OPT_PORTS) == 0 || strcmp(opt, OPT_PORT) == 0) {
		return parsePorts(value, options);
	}
	if(strcmp(opt, OPT_SCAN) == 0) {
		return parseScanWords(value, ac, av, i, options);
	}
	if(strcmp(opt, OPT_TIMEOUT) == 0) {
		return parseInt(value, 1, MAX_TIMEOUT, &options->timeout);
	}
	if(strcmp(opt, OPT_TTL) == 0) {
		return parseInt(value, 1, 255, &options->ttl);
	}
	return parseSourceIp(value, options);
}

int parser(int ac, char** av, Options* options)
{
	if(ac < 2) {
		return (printHelp(), 1);
	}
	for(int i = 1; i < ac; i++) {
		int ret = parseOption(ac, av, &i, options);
		if(ret != 0) {
			return ret;
		}
	}
	if(options->targetCount == 0) {
		return (fprintf(stderr, "[ft_nmap] missing target: use --ip or --file\n"), -1);
	}
	applyDefaults(options);
	return 0;
}
