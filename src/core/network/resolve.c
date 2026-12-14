/**
 * @file    scan.c
 * @brief   Batch-based port scanner with parallel workers.
 *
 *
 * Each worker owns a pcap handle and claims port batches from a shared
 * counter. All workers see every reply; each keeps only those matching
 * its own probes.
 */

#include "ft_nmap.h"

/* --- private API --- */

static int findSourceAddr(struct in_addr dst, struct in_addr* src)
{
    struct sockaddr_in remote;
    struct sockaddr_in local;
    socklen_t len = sizeof(local);
    int sock = socket(AF_INET, SOCK_DGRAM, 0);

    if(sock < 0)
        return (fprintf(stderr, "[ft_nmap] socket: %s\n", strerror(errno)), -1);
    memset(&remote, 0, sizeof(remote));
    remote.sin_family = AF_INET;
    remote.sin_addr = dst;
    remote.sin_port = htons(80);
    if(connect(sock, (struct sockaddr*)&remote, sizeof(remote)) != 0
        || getsockname(sock, (struct sockaddr*)&local, &len) != 0) {
        fprintf(stderr, "[ft_nmap] cannot find a route: %s\n", strerror(errno));
        close(sock);
        return -1;
    }
    *src = local.sin_addr;
    close(sock);
    return 0;
}

/* --- public API --- */

int resolveTarget(const char* input, Target* target)
{
    struct addrinfo hints;
    struct addrinfo* res;
    int err;

    memset(target, 0, sizeof(*target));
    snprintf(target->name, sizeof(target->name), "%s", input);

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    err = getaddrinfo(input, NULL, &hints, &res);
    if(err != 0)
        return (fprintf(stderr, "[ft_nmap] cannot resolve '%s': %s\n", input, gai_strerror(err)), -1);
    target->addr = ((struct sockaddr_in*)res->ai_addr)->sin_addr;
    freeaddrinfo(res);
    inet_ntop(AF_INET, &target->addr, target->ip, sizeof(target->ip));
    if(findSourceAddr(target->addr, &target->source) != 0)
        return -1;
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
