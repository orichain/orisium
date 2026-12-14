#ifndef UTILITIES_H
#define UTILITIES_H

#if defined(__linux__)
#include <sys/random.h>
#else
#define AI_V4MAPPED 0
#endif

#include "constants.h"
#include "fips202.h"
#include "log.h"
#include "oritlsf.h"
#include "poly1305-donna.h"
#include "randombytes.h"
#include "types.h"
#include "xorshiro128plus.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <sys/stat.h>

#include "utilities/numeric.h"
#include "utilities/encoding.h"
#include "utilities/crypto.h"
#include "utilities/counter.h"
#include "utilities/timing.h"
#include "utilities/network.h"
#include "utilities/ntp.h"
#include "utilities/resources.h"

#endif
