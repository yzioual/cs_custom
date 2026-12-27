/**
 * @file    resolve.c
 * @brief   Target resolution: hostname or IPv4 -> address, the local source address the kernel
 *          would use to reach it, and reverse DNS for --dns.
 */

#include "ft_nmap.h"

/* --- private API --- */

static int findSourceAddr(struct in_addr dst, struct in_addr* src)
{
	struct sockaddr_in remote;
	struct sockaddr_in local;
	socklen_t len = sizeof(local);
	int skt = socket(AF_INET, SOCK_DGRAM, 0);

	if(skt < 0) {
		return (fprintf(stderr, "[ft_nmap] socket: %s\n", strerror(errno)), -1);
	}
	memset(&remote, 0, sizeof(remote));
	remote.sin_family = AF_INET;
	remote.sin_addr = dst;
	remote.sin_port = htons(80);
	if(connect(skt, (struct sockaddr*)&remote, sizeof(remote)) != 0
		|| getsockname(skt, (struct sockaddr*)&local, &len) != 0) {
		fprintf(stderr, "[ft_nmap] cannot find a route: %s\n", strerror(errno));
		close(skt);
		return -1;
	}
	*src = local.sin_addr;
	close(skt);
	return 0;
}

/*
 * getaddrinfo() also takes the old short forms: "192.168.1" means 192.168.0.1, and "127"
 * means 0.0.0.127. Nobody types them on purpose, so refuse them instead of scanning
 * another machine.
 */
static bool isShortAddress(const char* input)
{
	struct in_addr addr;

	return inet_aton(input, &addr) != 0 && inet_pton(AF_INET, input, &addr) != 1;
}

/* --- public API --- */

int resolveTarget(const char* input, Target* target)
{
	struct addrinfo hints;
	struct addrinfo* res;
	int err;

	if(isShortAddress(input)) {
		return (fprintf(stderr, "[ft_nmap] '%s' is not a full IPv4 address (a.b.c.d)\n", input), -1);
	}
	memset(target, 0, sizeof(*target));
	snprintf(target->name, sizeof(target->name), "%s", input);

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	err = getaddrinfo(input, NULL, &hints, &res);
	if(err != 0) {
		return (fprintf(stderr, "[ft_nmap] cannot resolve '%s': %s\n", input, gai_strerror(err)), -1);
	}
	target->addr = ((struct sockaddr_in*)res->ai_addr)->sin_addr;
	freeaddrinfo(res);
	inet_ntop(AF_INET, &target->addr, target->ip, sizeof(target->ip));
	if(findSourceAddr(target->addr, &target->source) != 0) {
		return -1;
	}
	return 0;
}

bool reverseDns(struct in_addr addr, char* host, size_t len)
{
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr = addr;
	return getnameinfo((struct sockaddr*)&sa, sizeof(sa), host, len, NULL, 0, NI_NAMEREQD) == 0;
}
