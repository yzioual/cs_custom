/**
 * @file    ports.c
 * @brief   --ports parsing: "80", "1-10", "1,5-15"... -> options->ports,
 *          sorted, without duplicates, at most MAX_PORTS ports.
 */

#include "ft_nmap.h"

#define PORT_SEPARATORS ", \t"

/*
 * Reads one token: "80" (single port) or "1-10" (range).
 * Fills start and end. For a single port, start == end.
 */
static int parseRange(char* token, int* start, int* end)
{
	char* dash = strchr(token, '-');

	if(dash == NULL) {
		if(parseInt(token, 1, MAX_PORT_NUMBER, start) != 0) {
			return -1;
		}
		*end = *start;
		return 0;
	}
	if(dash == token || dash[1] == '\0') { /* "-5" (negative port) or "5-" */
		return (fprintf(stderr, "[ft_nmap] invalid port '%s': use N or N-M with 1 <= N <= M <= 65535\n", token), -1);
	}
	*dash = '\0'; /* "1-10" becomes "1" and "10" */
	if(parseInt(token, 1, MAX_PORT_NUMBER, start) != 0 || parseInt(dash + 1, 1, MAX_PORT_NUMBER, end) != 0) {
		return -1;
	}
	if(*start > *end) {
		fprintf(stderr, "[ft_nmap] invalid port range '%s-%s'\n", token, dash + 1);
		return -1;
	}
	return 0;
}

/*
 * Splits copy on commas and spaces, and ticks wanted[p] for every port asked for.
 * copy is modified by strtok: the caller owns it and frees it.
 */
static int markPorts(char* copy, bool* wanted)
{
	char* token = strtok(copy, PORT_SEPARATORS);
	int start;
	int end;

	while(token != NULL) {
		if(parseRange(token, &start, &end) != 0) {
			return -1;
		}
		for(int p = start; p <= end; p++) {
			wanted[p] = true;
		}
		token = strtok(NULL, PORT_SEPARATORS);
	}
	return 0;
}

/*
 * Reads the checklist from 1 to 65535 into options->ports:
 * sorted and without duplicates.
 */
static int collectPorts(const bool* wanted, Options* options)
{
	options->portCount = 0;
	for(int p = 1; p <= MAX_PORT_NUMBER; p++) {
		if(!wanted[p]) {
			continue;
		}
		if(options->portCount == MAX_PORTS) {
			fprintf(stderr, "[ft_nmap] cannot scan more than %d ports\n", MAX_PORTS);
			return -1;
		}
		options->ports[options->portCount++] = p;
	}
	if(options->portCount == 0) {
		fprintf(stderr, "[ft_nmap] empty port list\n");
		return -1;
	}
	return 0;
}

/* arg is the text after --ports, e.g. "80,1-3,2". A second --ports adds to the first. */
int parsePorts(const char* arg, Options* options)
{
	bool reservedPorts[MAX_PORT_NUMBER + 1] = { false };
	char* copy = strdup(arg);
	int ret;

	if(copy == NULL) {
		return (fprintf(stderr, "[ft_nmap] strdup failed.\n"), -1);
	}
	for(int i = 0; i < options->portCount; i++) {
		reservedPorts[options->ports[i]] = true;
	}
	ret = markPorts(copy, reservedPorts);
	free(copy);
	if(ret != 0) {
		return -1;
	}
	return collectPorts(reservedPorts, options);
}
