#ifndef FT_NMAP
#define FT_NMAP

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/************** Defaults **************/
#define MAX_PORTS 1024 /* Max Number ports per scan */
#define MAX_PORT_NUMBER 65535 /* Total number of available port under Linux */
#define DEFAULT_PORT_FIRST 1
#define DEFAULT_PORT_LAST 1024
#define MAX_SPEEDUP 250
#define DEFAULT_SPEEDUP 0
#define DEFAULT_TIMEOUT 700
#define DEFAULT_TTL 64

/* Data Structs */
typedef enum {
    Unknown,
    Success,
    Failure,
} ScanResult;

typedef enum {
    SCAN_SYN,
    SCAN_NULL,
    SCAN_ACK,
    SCAN_FIN,
    SCAN_XMAS,
    SCAN_UDP,
    SCAN_COUNT,
} ScanType;

typedef struct {
    char** targets;
    int targetCount;
    int ports[MAX_PORTS];
    int portCount;
    bool scans[SCAN_COUNT];
    int speedup;
} Options;

/************** Parsing **************/
int parser(int ac, char** av, Options* options);
int parseInt(const char* s, int min, int max, int* out);
int parsePorts(const char* arg, Options* options);
int parseScans(const char* arg, Options* options);
const char* scanName(ScanType scan);

/************** Display **************/
void printHelp(void);
void printOptions(Options* o); /* for debugging purposes */

#endif
