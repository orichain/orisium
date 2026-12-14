#ifndef UTILITIES_NTP_H
#define UTILITIES_NTP_H

#include "log.h"
#include "types.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <endian.h>
#else
#include <sys/endian.h>
#endif

#define NTP_PACKET_SIZE 48
#define NTP_EPOCH_OFFSET_SEC 2208988800LL

static inline int64_t ntp_timestamp_to_unix_ns(const uint8_t *p) {
    uint32_t sec_be;
    uint32_t frac_be;
    memcpy(&sec_be, p, sizeof(uint32_t));
    memcpy(&frac_be, p + sizeof(uint32_t), sizeof(uint32_t));
    int64_t unix_sec = (int64_t)ntohl(sec_be) - NTP_EPOCH_OFFSET_SEC;
    uint64_t frac_ns = ((uint64_t)ntohl(frac_be) * 1000000000ULL) >> 32;
    return unix_sec * 1000000000LL + (int64_t)frac_ns;
}

static inline status_t ntp_query_offset(const char *label, const char *server, uint16_t port, uint32_t timeout_ms, int64_t *offset_ns, uint64_t *rtt_ns) {
    if (!label || !server || !offset_ns || !rtt_ns) {
        LOG_ERROR("%sInvalid input pointers.", label ? label : "[NTP]: ");
        return FAILURE;
    }
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    struct addrinfo *res = NULL;
    int gai = getaddrinfo(server, port_str, &hints, &res);
    if (gai != 0 || !res) {
        LOG_DEBUG("%sNTP query %s getaddrinfo: %s", label, server, gai_strerror(gai));
        return FAILURE;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        LOG_DEBUG("%sNTP query %s socket: %s", label, server, strerror(errno));
        freeaddrinfo(res);
        return FAILURE;
    }
    uint8_t packet[NTP_PACKET_SIZE];
    memset(packet, 0, sizeof(packet));
    packet[0] = 0x23;
    struct timespec ts1;
    if (clock_gettime(CLOCK_REALTIME, &ts1) == -1) {
        LOG_ERROR("%sclock_gettime: %s", label, strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return FAILURE;
    }
    uint32_t tx_sec = htobe32((uint32_t)(ts1.tv_sec + NTP_EPOCH_OFFSET_SEC));
    uint32_t tx_frac = htobe32((uint32_t)(((uint64_t)ts1.tv_nsec * (1ULL << 32)) / 1000000000ULL));
    memcpy(packet + 40, &tx_sec, sizeof(uint32_t));
    memcpy(packet + 44, &tx_frac, sizeof(uint32_t));
    int64_t t1 = (int64_t)ts1.tv_sec * 1000000000LL + (int64_t)ts1.tv_nsec;
    if (sendto(fd, packet, sizeof(packet), 0, res->ai_addr, res->ai_addrlen) != (ssize_t)sizeof(packet)) {
        LOG_DEBUG("%sNTP query %s sendto: %s", label, server, strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return FAILURE;
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int poll_rc = poll(&pfd, 1, (int)timeout_ms);
    if (poll_rc <= 0 || !(pfd.revents & POLLIN)) {
        LOG_DEBUG("%sNTP query %s timeout.", label, server);
        close(fd);
        freeaddrinfo(res);
        return FAILURE;
    }
    uint8_t recv_buf[NTP_PACKET_SIZE];
    ssize_t recv_len = recv(fd, recv_buf, sizeof(recv_buf), 0);
    struct timespec ts4;
    if (clock_gettime(CLOCK_REALTIME, &ts4) == -1) {
        LOG_ERROR("%sclock_gettime: %s", label, strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return FAILURE;
    }
    int64_t t4 = (int64_t)ts4.tv_sec * 1000000000LL + (int64_t)ts4.tv_nsec;
    close(fd);
    freeaddrinfo(res);
    if (recv_len < NTP_PACKET_SIZE) {
        LOG_DEBUG("%sNTP query %s short response: %zd", label, server, recv_len);
        return FAILURE;
    }
    uint8_t mode = recv_buf[0] & 0x07;
    uint8_t leap = recv_buf[0] >> 6;
    uint8_t stratum = recv_buf[1];
    if (leap == 3 || (mode != 4 && mode != 5) || stratum == 0 || stratum > 15) {
        LOG_DEBUG("%sNTP query %s invalid response mode %u stratum %u leap %u.", label, server, mode, stratum, leap);
        return FAILURE;
    }
    if (memcmp(recv_buf + 24, packet + 40, sizeof(uint32_t) + sizeof(uint32_t)) != 0) {
        LOG_DEBUG("%sNTP query %s originate mismatch.", label, server);
        return FAILURE;
    }
    int64_t t2 = ntp_timestamp_to_unix_ns(recv_buf + 32);
    int64_t t3 = ntp_timestamp_to_unix_ns(recv_buf + 40);
    __int128 offset_sum = (__int128)(t2 - t1) + (__int128)(t3 - t4);
    __int128 delay = (__int128)(t4 - t1) - (__int128)(t3 - t2);
    if (delay < 0) {
        LOG_DEBUG("%sNTP query %s negative delay.", label, server);
        return FAILURE;
    }
    *offset_ns = (int64_t)(offset_sum / 2);
    *rtt_ns = (uint64_t)delay;
    return SUCCESS;
}

#endif
