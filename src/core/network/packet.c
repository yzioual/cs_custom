/**
 * @file    packet.c
 * @brief   Build raw IPv4 + TCP/UDP probe packets and send them on the raw socket.
 */

#include "ft_nmap.h"

/* ---- private API ---- */

/*
 * A UDP service answers only a request it understands, so an empty datagram makes
 * an open port look Open|Filtered. These are the smallest requests that get a reply.
 */
static const struct {
	uint16_t port;
	uint8_t len;
	uint8_t data[UDP_PAYLOAD_MAX];
} udpPayloads[] = {
	/* DNS: one question, version.bind TXT CH */
	{ 53, 30, "\x2a\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04"
			  "bind\x00\x00\x10\x00\x03" },
	/* NTP: version 4, client mode, clock not synchronized */
	{ 123, 48, "\xe3" },
	/* SNMPv3: engine discovery, needs no community name */
	{ 161, 60, "\x30\x3a\x02\x01\x03\x30\x0f\x02\x02\x4a\x69\x02\x03\x00\xff\xe3\x04\x01\x04\x02"
			   "\x01\x03\x04\x10\x30\x0e\x04\x00\x02\x01\x00\x02\x01\x00\x04\x00\x04\x00\x04\x00"
			   "\x30\x12\x04\x00\x04\x00\xa0\x0c\x02\x02\x37\xf0\x02\x01\x00\x02\x01\x00\x30\x00" },
};

/* Copies the request for this port into payload. Returns its length, 0 if there is none. */
static size_t fillUdpPayload(uint16_t port, uint8_t* payload)
{
	for(size_t i = 0; i < sizeof(udpPayloads) / sizeof(udpPayloads[0]); i++) {
		if(udpPayloads[i].port == port) {
			memcpy(payload, udpPayloads[i].data, udpPayloads[i].len);
			return udpPayloads[i].len;
		}
	}
	return 0;
}

static uint8_t tcpFlagsFor(ScanType scan)
{
	if(scan == SCAN_SYN) {
		return TH_SYN;
	}
	if(scan == SCAN_ACK) {
		return TH_ACK;
	}
	if(scan == SCAN_FIN) {
		return TH_FIN;
	}
	if(scan == SCAN_XMAS) {
		return TH_FIN | TH_PUSH | TH_URG;
	}
	return 0; /* SCAN_NULL: no flags at all */
}

static void buildIpHeader(const Probe* probe, struct iphdr* ip, size_t totalLen, uint8_t protocol)
{
	ip->version = 4;
	ip->ihl = 5;
	ip->tos = 0;
	ip->tot_len = htons((uint16_t)totalLen);
	ip->id = htons((uint16_t)(probe->srcPort ^ probe->dstPort));
	ip->frag_off = 0;
	ip->ttl = probe->ttl;
	ip->protocol = protocol;
	ip->saddr = probe->src.s_addr;
	ip->daddr = probe->dst.s_addr;
	ip->check = 0;
	ip->check = htons(checksum(ip, sizeof(*ip)));
}

static size_t buildTcp(const Probe* probe, uint8_t* packet)
{
	struct iphdr* ip = (struct iphdr*)packet;
	struct tcphdr* tcp = (struct tcphdr*)(packet + sizeof(*ip));
	size_t len = sizeof(*ip) + sizeof(*tcp);

	tcp->th_sport = htons(probe->srcPort);
	tcp->th_dport = htons(probe->dstPort);
	tcp->th_seq = htonl(0x2A000000U | probe->dstPort);
	tcp->th_ack = 0;
	tcp->th_off = 5;
	tcp->th_flags = tcpFlagsFor(probe->scan);
	tcp->th_win = htons(1024);
	tcp->th_urp = 0;
	tcp->th_sum = 0;
	tcp->th_sum = htons(transportChecksum(probe->src, probe->dst, IPPROTO_TCP, tcp, sizeof(*tcp)));
	buildIpHeader(probe, ip, len, IPPROTO_TCP);
	return len;
}

static size_t buildUdp(const Probe* probe, uint8_t* packet)
{
	struct iphdr* ip = (struct iphdr*)packet;
	struct udphdr* udp = (struct udphdr*)(packet + sizeof(*ip));
	size_t udpLen = sizeof(*udp) + fillUdpPayload(probe->dstPort, (uint8_t*)(udp + 1));
	size_t len = sizeof(*ip) + udpLen;

	udp->uh_sport = htons(probe->srcPort);
	udp->uh_dport = htons(probe->dstPort);
	udp->uh_ulen = htons((uint16_t)udpLen);
	udp->uh_sum = 0;
	udp->uh_sum = htons(transportChecksum(probe->src, probe->dst, IPPROTO_UDP, udp, udpLen));
	if(udp->uh_sum == 0) { /* 0 means "no checksum" in UDP: send 0xFFFF instead */
		udp->uh_sum = 0xFFFF;
	}
	buildIpHeader(probe, ip, len, IPPROTO_UDP);
	return len;
}

/* ---- public API ---- */

size_t buildProbe(const Probe* probe, uint8_t* packet)
{
	memset(packet, 0, PROBE_MAX_SIZE);
	if(probe->scan == SCAN_UDP) {
		return buildUdp(probe, packet);
	}
	return buildTcp(probe, packet);
}

/**
 * @brief   Create the raw socket every probe is sent on (opened once, shared by all threads).
 *
 *          IPPROTO_RAW + IP_HDRINCL: we write the whole IP header ourselves, so one socket
 *          sends both TCP and UDP probes, to any destination. It is send-only: an IPPROTO_RAW
 *          socket never receives anything; replies are read with pcap.
 *          Needs root (CAP_NET_RAW).
 *
 * @return  The socket's file descriptor, or -1 on error (message already printed).
 */
int openRawSocket(void)
{
	int one = 1;
	int skt = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);

	if(skt < 0) {
		fprintf(stderr, "[ft_nmap] raw socket: %s (run as root)\n", strerror(errno));
		return -1;
	}

	if(setsockopt(skt, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) != 0) {
		fprintf(stderr, "[ft_nmap] IP_HDRINCL: %s\n", strerror(errno));
		close(skt);
		return -1;
	}
	return skt;
}

int sendProbe(int skt, const Probe* probe)
{
	uint8_t packet[PROBE_MAX_SIZE];
	struct sockaddr_in dst;
	size_t len = buildProbe(probe, packet);

	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_addr = probe->dst; /* the kernel routes on this; the port is ignored */
	if(sendto(skt, packet, len, 0, (struct sockaddr*)&dst, sizeof(dst)) < 0) {
		fprintf(stderr, "[ft_nmap] sendto: %s\n", strerror(errno));
		return -1;
	}

	return 0;
}
