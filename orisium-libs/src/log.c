#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "log.h"
#include "utilities/timing.h"

#if defined(PRODUCTION) || (defined(DEVELOPMENT) && defined(TOFILE))
#include <errno.h>
#include <sys/stat.h>

static FILE *log_fp = NULL;
static char current_filename[64] = "";

static void get_log_filename(char *buf, size_t len) {
    time_t t = time(NULL);
    struct tm tm_info;
    localtime_r(&t, &tm_info);
    snprintf(buf, len, "logs/%04d-%02d-%02d.log",
            tm_info.tm_year + 1900,
            tm_info.tm_mon + 1,
            tm_info.tm_mday);
}

void log_init() {
    struct stat st = {0};
    if (stat("logs", &st) == -1) {
        mkdir("logs", 0755);
    }
    get_log_filename(current_filename, sizeof(current_filename));
    log_fp = fopen(current_filename, "w+");
    if (!log_fp) {
        fprintf(stderr, "Failed to open log file: %s\n", strerror(errno));
        exit(EXIT_FAILURE);
    }
}

void log_close() {
    if (log_fp) {
        fclose(log_fp);
        log_fp = NULL;
    }
}

static FILE *log_open_today() {
    char filename[64];
    get_log_filename(filename, sizeof(filename));
    if (strcmp(filename, current_filename) != 0) {
        log_close();
        strncpy(current_filename, filename, sizeof(current_filename));
        log_fp = fopen(current_filename, "a");
        if (!log_fp) {
            fprintf(stderr, "Failed to open log file: %s\n", strerror(errno));
            return NULL;
        }
    }
    return log_fp;
}
#endif

#ifdef PRODUCTION
void log_no_write(const char *level, const char *fmt, ...) {
}

void log_write(const char *level, const char *fmt, ...) {
    FILE *out = log_open_today();
    if (!out) {
        return;
    }
    char timebuf[32];
    get_time_str(timebuf, sizeof(timebuf));
    fprintf(out, "[%s] [%s] ", timebuf, level);
    va_list args;
    va_start(args, fmt);
    vfprintf(out, fmt, args);
    va_end(args);
    fprintf(out, "\n");
    fflush(out);
}
#elif defined(DEVELOPMENT)
void log_no_write(const char *level, const char *file, const char *func, int line, const char *fmt, ...) {
}

#ifdef TOSCREEN
void log_write(const char *level, const char *file, const char *func, int line, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    time_t t = time(NULL);
    struct tm tm_info;
    localtime_r(&t, &tm_info);
    size_t time_buf_len = 32;
    char time_buf[time_buf_len];
    strftime(time_buf, time_buf_len, "%Y-%m-%d %H:%M:%S", &tm_info);
    FILE *out = (level[0] == 'E' || level[0] == 'W') ? stderr : stdout;
    fprintf(out, "[%s] [%s] (%s:%s:%d)\n", time_buf, level, file, func, line);
    vfprintf(out, fmt, args);
    fprintf(out, "\n");
    va_end(args);
}
#elif defined(TOFILE)
void log_write(const char *level, const char *file, const char *func, int line, const char *fmt, ...) {
    FILE *out = log_open_today();
    if (!out) {
        return;
    }
    char timebuf[32];
    get_time_str(timebuf, sizeof(timebuf));
    fprintf(out, "[%s] [%s] (%s:%s:%d)\n", timebuf, level, file, func, line);
    va_list args;
    va_start(args, fmt);
    vfprintf(out, fmt, args);
    va_end(args);
    fprintf(out, "\n");
    fflush(out);
}
#endif
#endif
