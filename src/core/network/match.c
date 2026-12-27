/**
 * @file    match.c
 * @brief   Reply matching: which captured packet answers which probe, and the wait loop
 *          that collects the replies of one batch (early exit when all probes are answered).
 */

#include "ft_nmap.h"

static bool matchesTransport(const Packet* packet, const Probe* probe)
{
	bool udpProbe = (probe->scan == SCAN_UDP);

	if(packet->protocol == IPPROTO_UDP && !udpProbe) {
		return false;
	}
	if(packet->protocol == IPPROTO_TCP && udpProbe) {
		return false;
	}
	return packet->src.s_addr == probe->dst.s_addr && packet->dst.s_addr == probe->src.s_addr
		&& packet->srcPort == probe->dstPort && packet->dstPort == probe->srcPort;
}

static bool matchesIcmp(const Packet* packet, const Probe* probe)
{
	uint8_t protocol = (probe->scan == SCAN_UDP ? IPPROTO_UDP : IPPROTO_TCP);

	return packet->icmpType == ICMP_DEST_UNREACH && packet->dst.s_addr == probe->src.s_addr
		&& packet->innerProtocol == protocol && packet->innerDst.s_addr == probe->dst.s_addr
		&& packet->innerSrcPort == probe->srcPort && packet->innerDstPort == probe->dstPort;
}

static bool matches(const Packet* packet, const Probe* probe)
{
	if(packet->protocol == IPPROTO_ICMP) {
		return matchesIcmp(packet, probe);
	}
	return matchesTransport(packet, probe);
}

static void recordReply(const Packet* packet, Reply* reply)
{
	reply->received = true;
	reply->protocol = packet->protocol;
	reply->tcpFlags = packet->tcpFlags;
	reply->icmpType = packet->icmpType;
	reply->icmpCode = packet->icmpCode;
	reply->ttl = packet->ttl;
}

static bool assignPacket(const Packet* packet, const Probe* probes, Reply* replies, int count)
{
	for(int i = 0; i < count; i++) {
		if(!replies[i].received && matches(packet, &probes[i])) {
			recordReply(packet, &replies[i]);
			return true;
		}
	}
	return false;
}

/**
 * @brief   Collect replies until every probe is answered or the deadline passes.
 *
 *          Probes already answered are left alone, so the caller can send the silent ones
 *          again and call this once more with the same arrays.
 *
 * @param   replies   One per probe, zeroed by the caller before the first call.
 * @param   deadline  When to stop, on the nowMs() clock.
 * @return  The number of probes still unanswered, or -1 if the capture failed.
 */
int waitForReplies(pcap_t* handle, const Probe* probes, Reply* replies, int count, uint64_t deadline)
{
	struct pcap_pkthdr* header;
	const u_char* frame;
	Packet packet;
	int offset = linkOffset(pcap_datalink(handle));
	int waiting = 0;
	int rc = 1;

	if(offset < 0) {
		return (fprintf(stderr, "[ft_nmap] unsupported link type %d\n", pcap_datalink(handle)), -1);
	}
	for(int i = 0; i < count; i++) {
		waiting += !replies[i].received;
	}

	while(waiting > 0 && (rc = waitForPackets(handle, deadline)) > 0) {
		while((rc = pcap_next_ex(handle, &header, &frame)) == 1) {
			if(decodePacket(frame, header->caplen, offset, &packet)
				&& assignPacket(&packet, probes, replies, count)) {
				waiting--;
			}
		}
		if(rc < 0) {
			return (fprintf(stderr, "[ft_nmap] pcap_next_ex: %s\n", pcap_geterr(handle)), -1);
		}
	}
	return (rc < 0 ? -1 : waiting);
}
