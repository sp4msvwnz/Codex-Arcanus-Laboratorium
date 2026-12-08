#ifndef AEGIS_NETWORK_H
#define AEGIS_NETWORK_H

#include <stdint.h>
#include <stdbool.h>
#include <net/if.h>
#include <arpa/inet.h>

/* Project information */

#define AEGIS_VERSION "0.2.1"
#define AEGIS_MODULE "OCULUS"

/* Network COnfiguration */

#define DEFAULT_INTERFACE "en0"
#define SAMPLE_INTERVAL 1
#define MAX_PIDS 4096

/* Network Traffic Stats */

typedef struct
{
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	double timestamp;
} TrafficStats;

/* Network Interface Inf. */

typedef struct 
{
	char name[IFNAMSIZ];
	char address[INET6_ADDRSTRLEN];
	int family;
	bool is_up;
} NetworkInterface;

/* TCP Connection Inf */

typedef struct 
{
	int pid;
	char process[256];

	char local_address[INET6_ADDRSTRLEN];
	char remote_address[INET6_ADDRSTRLEN];

	uint16_t local_port;
	uint16_t remote_port;

	char state[32];
} NetworkConnection;

/* Traffic Function Declarations */

bool get_traffic(
    const char *interface,
    TrafficStats *stats );

double calculate_mbps(
    uint64_t previous,
    uint64_t current,
    double elpased
);

#endif
