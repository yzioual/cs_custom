#ifndef FT_NMAP
#define FT_NMAP

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <arpa/inet.h> /* inet_ntop, inet_pton, INET_ADDRSTRLEN */
#include <netdb.h> /* getaddrinfo, freeaddrinfo, gai_strerror */
#include <netinet/in.h> /* struct in_addr, struct sockaddr_in */
#include <netinet/ip.h> /* struct iphdr */
#include <netinet/ip_icmp.h> /* ICMP_DEST_UNREACH, ICMP_PORT_UNREACH */
#include <netinet/tcp.h> /* struct tcphdr, TH_SYN, TH_ACK, TH_RST, ... */
#include <netinet/udp.h> /* struct udphdr */
#include <pcap/pcap.h> /* packet capture */
#include <poll.h> /* poll: waiting for captured packets */
#include <pthread.h> /* --speedup threads */
#include <sys/socket.h> /* socket, connect, getsockname */
#include <sys/time.h> /* gettimeofday */
#include <unistd.h> /* close */

/************** Global Defaults **************/
#define MAX_PORTS 1024 /* at most 1024 ports per scan (subject rule) */
#define MAX_PORT_NUMBER 65535 /* highest port number: ports are 16-bit in TCP and UDP */
#define DEFAULT_PORT_FIRST 1
#define DEFAULT_PORT_LAST 1024
#define MAX_SPEEDUP 250
#define DEFAULT_SPEEDUP 0
#define DEFAULT_TIMEOUT 700 /* ms to wait for the replies of one batch */
#define MAX_TIMEOUT 60000
#define SEND_ATTEMPTS 3 /* sends per silent probe, spread over the timeout: packets get lost */
#define UDP_RETRY_PERIOD 1000 /* ms: Linux sends one ICMP error per second to a given host */
#define UDP_RETRY_DRY 2 /* give up after this many UDP retries without news from the target */
#define UDP_RETRY_PORTS 16 /* no UDP retry above this: at one answer per second, 1024 ports take 17 min */
#define DEFAULT_TTL 64
#define SRC_PORT_BASE 40000 /* probes leave from 40000 + scan type: tells apart the 6 scans of one port */
#define BATCH_PORTS 16 /* at most this many ports sent together, then one wait for all their replies */

/* Data Structs */
typedef enum {
	SCAN_SYN,
	SCAN_NULL,
	SCAN_FIN,
	SCAN_XMAS,
	SCAN_ACK,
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
	int timeout;
	int ttl;
	bool spoof;
	struct in_addr sourceIp;
	bool dns;
	bool os;
} Options;

typedef enum {
	STATE_UNKNOWN,
	STATE_OPEN,
	STATE_CLOSED,
	STATE_FILTERED,
	STATE_OPEN_FILTERED,
	STATE_UNFILTERED,
} PortState;

typedef struct {
	bool received;
	uint8_t protocol;
	uint8_t tcpFlags;
	uint8_t icmpType;
	uint8_t icmpCode;
	uint8_t ttl;
} Reply;

typedef struct {
	int port;
	PortState states[SCAN_COUNT];
	uint8_t ttl;
} PortResult;

/************** Network-related defs **************/
typedef struct {
	char name[256];
	char ip[INET_ADDRSTRLEN];
	struct in_addr addr;
	struct in_addr source;
} Target;

typedef struct {
	ScanType scan;
	struct in_addr src;
	struct in_addr dst;
	uint16_t srcPort;
	uint16_t dstPort;
	uint8_t ttl;
} Probe;

#define UDP_PAYLOAD_MAX 64
#define SEGMENT_MAX_SIZE (sizeof(struct udphdr) + UDP_PAYLOAD_MAX) /* larger than a TCP header */
#define PROBE_MAX_SIZE (sizeof(struct iphdr) + SEGMENT_MAX_SIZE)

/*
 * One captured packet, decoded. For an ICMP error, the "inner" fields
 * describe OUR probe that the error is about (ICMP quotes it back).
 */
typedef struct {
	uint8_t protocol; /* IPPROTO_TCP, IPPROTO_UDP or IPPROTO_ICMP */
	struct in_addr src;
	struct in_addr dst;
	uint8_t ttl;
	uint16_t srcPort; /* TCP/UDP only, host order */
	uint16_t dstPort;
	uint8_t tcpFlags;
	uint8_t icmpType;
	uint8_t icmpCode;
	uint8_t innerProtocol; /* ICMP errors only: the quoted probe */
	uint16_t innerSrcPort;
	uint16_t innerDstPort;
	struct in_addr innerDst; /* where the quoted probe was going */
} Packet;

#define CAPTURE_SNAPLEN 256 /* bytes kept per packet: headers are enough */
#define CAPTURE_READ_TIMEOUT 10 /* ms, required by pcap; we wait with poll() instead */
#define CAPTURE_BUFFER_SIZE (512 * 1024) /* bytes per handle: up to 250 are open at once */

/************** Parsing **************/
int parser(int ac, char** av, Options* options);
int parseInt(const char* s, int min, int max, int* out);
int parsePorts(const char* arg, Options* options);
int parseScans(const char* arg, Options* options);
const char* scanName(ScanType scan);

/************** Network **************/
int resolveTarget(const char* input, Target* target);
PortState classify(ScanType scan, const Reply* reply);
uint16_t checksum(const void* data, size_t len);
uint16_t transportChecksum(struct in_addr src, struct in_addr dst, uint8_t protocol, const void* segment,
	size_t len);
size_t buildProbe(const Probe* probe, uint8_t* packet);
int openRawSocket(void);
int sendProbe(int sock, const Probe* probe);
uint64_t nowMs(void);
pcap_t* openCapture(const Target* target);
int linkOffset(int datalink);
bool decodePacket(const u_char* frame, size_t caplen, int offset, Packet* out);
int waitForPackets(pcap_t* handle, uint64_t deadline);
int waitForReplies(pcap_t* handle, const Probe* probes, Reply* replies, int count, uint64_t deadline);
int scanTarget(int sock, const Options* options, const Target* target, PortResult* results);
bool reverseDns(struct in_addr addr, char* host, size_t len);

/************** Display **************/
void printHelp(void);
void printConfig(const Options* options, const Target* target);
void printResults(const Options* options, const Target* target, const PortResult* results);
const char* stateName(PortState state);

/************** Core **************/
void initOptions(Options* options);
void freeOptions(Options* options);

#endif
