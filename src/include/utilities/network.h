#ifndef UTILITIES_NETWORK_H
#define UTILITIES_NETWORK_H

#include "constants.h"
#include "log.h"
#include "types.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>

#if !defined(__linux__) && !defined(AI_V4MAPPED)
#define AI_V4MAPPED 0
#endif
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#if defined(__linux__)
#include <endian.h>
#else
#include <sys/endian.h>
#endif

static inline status_t set_nonblocking(const char* label, int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1) {
        LOG_ERROR("%sfcntl F_GETFL: %s", label, strerror(errno));
        return FAILURE;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        LOG_ERROR("%sfcntl F_SETFL O_NONBLOCK: %s", label, strerror(errno));
        return FAILURE;
    }
    return SUCCESS;
}

static inline status_t convert_str_to_sockaddr_in6(const char *ip_str, uint16_t port, struct sockaddr_in6 *addr) {
    struct in_addr ipv4;
    struct in6_addr ipv6;
    uint8_t out_ipv6[IPV6_ADDRESS_LEN];

    memset(addr, 0, sizeof(struct sockaddr_in6));
    addr->sin6_family = AF_INET6;
    addr->sin6_port = htobe16(port);
    addr->sin6_flowinfo = 0;
    addr->sin6_scope_id = 0;
    if (inet_pton(AF_INET6, ip_str, &ipv6) == 1) {
        memcpy(out_ipv6, &ipv6, IPV6_ADDRESS_LEN);
        memcpy(&(addr->sin6_addr), out_ipv6, IPV6_ADDRESS_LEN);
        return SUCCESS;
    }
    if (inet_pton(AF_INET, ip_str, &ipv4) == 1) {
        memset(out_ipv6, 0, 10);
        out_ipv6[10] = 0xff;
        out_ipv6[11] = 0xff;
        memcpy(&out_ipv6[12], &ipv4, IPV4_ADDRESS_LEN);
        memcpy(&(addr->sin6_addr), out_ipv6, IPV6_ADDRESS_LEN);
        return SUCCESS;
    }
    struct addrinfo hints, *res, *p;
    int status_gai;
    char port_str[6];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET6;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_V4MAPPED | AI_ADDRCONFIG;
    snprintf(port_str, sizeof(port_str), "%u", port);
    status_gai = getaddrinfo(ip_str, port_str, &hints, &res);
    if (status_gai != 0) {
        LOG_ERROR("getaddrinfo for '%s': %s", ip_str, gai_strerror(status_gai));
        return FAILURE;
    }
    for (p = res; p != NULL; p = p->ai_next) {
        if (p->ai_family == AF_INET6) {
            memcpy(addr, p->ai_addr, p->ai_addrlen);
            freeaddrinfo(res);
            return SUCCESS;
        }
    }
    LOG_ERROR("getaddrinfo untuk '%s' tidak menemukan alamat IPv6 atau IPv4-mapped yang sesuai.", ip_str);
    freeaddrinfo(res);
    return FAILURE;
}

static inline bool is_ipv4_mapped_in6(const struct sockaddr_in6 *addr) {
    if (!addr) {
        return false;
    }
    return IN6_IS_ADDR_V4MAPPED(&addr->sin6_addr);
}

static inline bool extract_ipv4_from_in6(
        const struct sockaddr_in6 *addr,
        struct in_addr *out)
{
    if (!addr || !out) {
        return false;
    }
    if (!IN6_IS_ADDR_V4MAPPED(&addr->sin6_addr)) {
        return false;
    }

    memcpy(&out->s_addr, &addr->sin6_addr.s6_addr[12], sizeof(out->s_addr));
    return true;
}

static inline bool convert_ipv4_to_v4mapped_v6(
        const struct sockaddr_in *src,
        struct sockaddr_in6 *dst)
{
    if (!src || !dst) {
        return false;
    }
    memset(dst, 0, sizeof(*dst));
    dst->sin6_family = AF_INET6;
    dst->sin6_port   = src->sin_port;
    dst->sin6_addr.s6_addr[10] = 0xff;
    dst->sin6_addr.s6_addr[11] = 0xff;
    memcpy(&dst->sin6_addr.s6_addr[12], &src->sin_addr.s_addr, 4);
#if !defined(__linux__)
    dst->sin6_len = sizeof(*dst);
#endif
    return true;
}

static inline void serialize_sockaddr_in6(const struct sockaddr_in6 *addr, uint8_t *buffer) {
    uint16_t family_be = htobe16(addr->sin6_family);
    uint16_t port_be = htobe16(addr->sin6_port);
    uint32_t flowinfo_be = htobe32(addr->sin6_flowinfo);
    uint32_t scopeid_be = htobe32(addr->sin6_scope_id);
    size_t offset = 0;
    memcpy(buffer + offset, &family_be, sizeof(family_be)); offset += sizeof(family_be);
    memcpy(buffer + offset, &port_be, sizeof(port_be)); offset += sizeof(port_be);
    memcpy(buffer + offset, &flowinfo_be, sizeof(flowinfo_be)); offset += sizeof(flowinfo_be);
    memcpy(buffer + offset, &(addr->sin6_addr), IPV6_ADDRESS_LEN); offset += IPV6_ADDRESS_LEN;
    memcpy(buffer + offset, &scopeid_be, sizeof(scopeid_be)); offset += sizeof(scopeid_be);
}

static inline void deserialize_sockaddr_in6(const uint8_t *buffer, struct sockaddr_in6 *addr) {
    memset(addr, 0, sizeof(struct sockaddr_in6));
    size_t offset = 0;
    uint16_t family_be;
    uint16_t port_be;
    uint32_t flowinfo_be;
    uint32_t scopeid_be;
    memcpy(&family_be, buffer + offset, sizeof(uint16_t)); offset += sizeof(uint16_t);
    memcpy(&port_be, buffer + offset, sizeof(uint16_t)); offset += sizeof(uint16_t);
    memcpy(&flowinfo_be, buffer + offset, sizeof(uint32_t)); offset += sizeof(uint32_t);
    memcpy(&(addr->sin6_addr), buffer + offset, IPV6_ADDRESS_LEN); offset += IPV6_ADDRESS_LEN;
    memcpy(&scopeid_be, buffer + offset, sizeof(uint32_t)); offset += sizeof(uint32_t);
    addr->sin6_family = be16toh(family_be);
    addr->sin6_port = be16toh(port_be);
    addr->sin6_flowinfo = be32toh(flowinfo_be);
    addr->sin6_scope_id = be32toh(scopeid_be);
}

static inline bool sockaddr_equal(const struct sockaddr *a, const struct sockaddr *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    if (a->sa_family != b->sa_family) {
        return false;
    }
    if (a->sa_family == AF_INET) {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)a;
        const struct sockaddr_in *b4 = (const struct sockaddr_in *)b;
        //if (a4->sin_port != b4->sin_port) {
        //    return false;
        //}
        if (memcmp(&a4->sin_addr, &b4->sin_addr, sizeof(struct in_addr)) != 0) {
            return false;
        }
        return true;
    } else if (a->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *b6 = (const struct sockaddr_in6 *)b;
        //if (a6->sin6_port != b6->sin6_port) {
        //    return false;
        //}
        if (memcmp(&a6->sin6_addr, &b6->sin6_addr, sizeof(struct in6_addr)) != 0) {
            return false;
        }
        //if (a6->sin6_flowinfo != b6->sin6_flowinfo) {
        //    return false;
        //}
        //if (a6->sin6_scope_id != b6->sin6_scope_id) {
        //    return false;
        //}
        return true;
    }
    return false;
}

#endif
