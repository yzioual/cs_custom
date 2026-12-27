/**
 * @file    capture.c
 * @brief   Packet capture with libpcap: open a filtered handle, wait for packets,
 *          decode a captured frame into a Packet.
 */

#include "ft_nmap.h"

#define MODE_ON 1 /* A switch to turn on a pcap mode */
#define MODE_OFF 0 /* A switch to turn off a pcap mode */

/*
 * Compiles the filter and gives it to the handle. Before libpcap 1.8, pcap_compile()
 * is not thread-safe: the lock covers this call only, because opening 250 handles one
 * after the other takes longer than the scan.
 */
static int setFilter(pcap_t* handle, const char* filter)
{
	static pthread_mutex_t compileLock = PTHREAD_MUTEX_INITIALIZER;
	struct bpf_program program;
	int ret;

	pthread_mutex_lock(&compileLock);
	ret = pcap_compile(handle, &program, filter, 1, PCAP_NETMASK_UNKNOWN);
	pthread_mutex_unlock(&compileLock);
	if(ret == 0) {
		ret = pcap_setfilter(handle, &program);
		pcap_freecode(&program);
	}
	return ret;
}

pcap_t* openCapture(const Target* target)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	char filter[128];
	pcap_t* handle = pcap_create("any", errbuf);

	if(handle == NULL) {
		return (fprintf(stderr, "[ft_nmap] pcap_create: %s\n", errbuf), NULL);
	}

	if(pcap_set_snaplen(handle, CAPTURE_SNAPLEN) != 0
		|| pcap_set_buffer_size(handle, CAPTURE_BUFFER_SIZE) != 0
		|| pcap_set_promisc(handle, MODE_OFF) != 0
		|| pcap_set_immediate_mode(handle, MODE_ON) != 0
		|| pcap_set_timeout(handle, CAPTURE_READ_TIMEOUT) != 0
		|| pcap_activate(handle) < 0) {
		fprintf(stderr, "[ft_nmap] pcap setup: %s\n", pcap_geterr(handle));
		pcap_close(handle);
		return NULL;
	}

	/* ICMP from anyone: a firewall on the way can reject us from ITS address */
	snprintf(filter, sizeof(filter), "(src host %s and (tcp or udp)) or icmp", target->ip);

	if(setFilter(handle, filter) != 0) {
		fprintf(stderr, "[ft_nmap] pcap filter '%s': %s\n", filter, pcap_geterr(handle));
		pcap_close(handle);
		return NULL;
	}

	if(pcap_setnonblock(handle, 1, errbuf) != 0) {
		fprintf(stderr, "[ft_nmap] pcap_setnonblock: %s\n", errbuf);
		pcap_close(handle);
		return NULL;
	}
	return handle;
}

static void decodeQuoted(const u_char* quoted, size_t len, Packet* out)
{
	const struct iphdr* ip = (const struct iphdr*)quoted;
	size_t ipLen;

	if(len < sizeof(*ip)) {
		return;
	}
	ipLen = (size_t)ip->ihl * 4;

	if(ip->version != 4 || ipLen < sizeof(*ip) || len < ipLen + 4) {
		return;
	}

	out->innerProtocol = ip->protocol;
	out->innerDst.s_addr = ip->daddr;
	out->innerSrcPort = (uint16_t)(quoted[ipLen] << 8 | quoted[ipLen + 1]);
	out->innerDstPort = (uint16_t)(quoted[ipLen + 2] << 8 | quoted[ipLen + 3]);
}

static bool decodeTransport(const u_char* l4, size_t len, Packet* out)
{
	if(out->protocol == IPPROTO_TCP) {
		const struct tcphdr* tcp = (const struct tcphdr*)l4;
		if(len < sizeof(*tcp)) {
			return false;
		}
		out->srcPort = ntohs(tcp->th_sport);
		out->dstPort = ntohs(tcp->th_dport);
		out->tcpFlags = tcp->th_flags;
		return true;
	}

	if(out->protocol == IPPROTO_UDP) {
		const struct udphdr* udp = (const struct udphdr*)l4;
		if(len < sizeof(*udp)) {
			return false;
		}
		out->srcPort = ntohs(udp->uh_sport);
		out->dstPort = ntohs(udp->uh_dport);
		return true;
	}

	if(out->protocol == IPPROTO_ICMP) {
		const struct icmphdr* icmp = (const struct icmphdr*)l4;
		if(len < sizeof(*icmp)) {
			return false;
		}
		out->icmpType = icmp->type;
		out->icmpCode = icmp->code;
		decodeQuoted(l4 + sizeof(*icmp), len - sizeof(*icmp), out);
		return true;
	}

	return false;
}

bool decodePacket(const u_char* frame, size_t caplen, int offset, Packet* out)
{
	const struct iphdr* ip;
	size_t ipLen;

	memset(out, 0, sizeof(*out));
	if(offset < 0 || caplen < (size_t)offset + sizeof(*ip)) {
		return false;
	}

	ip = (const struct iphdr*)(frame + offset);
	ipLen = (size_t)ip->ihl * 4; /* not always 20: IP options exist */

	if(ip->version != 4 || ipLen < sizeof(*ip) || caplen < (size_t)offset + ipLen) {
		return false;
	}

	out->protocol = ip->protocol;
	out->src.s_addr = ip->saddr;
	out->dst.s_addr = ip->daddr;
	out->ttl = ip->ttl;
	return decodeTransport(frame + offset + ipLen, caplen - (size_t)offset - ipLen, out);
}

int waitForPackets(pcap_t* handle, uint64_t deadline)
{
	uint64_t now = nowMs();
	struct pollfd pfd;

	if(now >= deadline) {
		return 0;
	}

	pfd.fd = pcap_get_selectable_fd(handle);
	pfd.events = POLLIN;

	if(poll(&pfd, 1, (int)(deadline - now)) < 0) {
		return (errno == EINTR ? 1 : -1);
	}
	return 1;
}

int linkOffset(int datalink)
{
	switch(datalink) {
	case DLT_EN10MB:
		return 14;
	case DLT_LINUX_SLL:
		return 16;
#ifdef DLT_LINUX_SLL2 /* libpcap 1.10 and later */
	case DLT_LINUX_SLL2:
		return 20;
#endif
	case DLT_NULL: /* BSD loopback */
	case DLT_LOOP:
		return 4;
	case DLT_RAW: /* bare IP */
		return 0;
	default:
		return -1;
	}
}
