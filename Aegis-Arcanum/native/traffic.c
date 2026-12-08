
#define _DARWIN_C_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <time.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/socket.h>

#define SAMPLE_INTERVAL 1

typedef struct
{
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    double timestamp;

} TrafficStats;


bool get_traffic(const char *interface,
                 TrafficStats *stats)
{
    struct ifaddrs *interfaces = NULL;
    struct ifaddrs *current = NULL;

    bool found = false;

    if (getifaddrs(&interfaces) == -1)
    {
        perror("getifaddrs");
        return false;
    }

    for (current = interfaces;
         current != NULL;
         current = current->ifa_next)
    {
        if (current->ifa_addr == NULL ||
            current->ifa_data == NULL)
        {
            continue;
        }

        if (current->ifa_addr->sa_family != AF_LINK)
        {
            continue;
        }

        if (strcmp(current->ifa_name, interface) != 0)
        {
            continue;
        }

        const struct if_data *data =
            current->ifa_data;

        stats->rx_bytes = data->ifi_ibytes;
        stats->tx_bytes = data->ifi_obytes;

        found = true;
        break;
    }

    freeifaddrs(interfaces);

    if (!found)
    {
        return false;
    }

    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) == -1)
    {
        perror("clock_gettime");
        return false;
    }

    stats->timestamp =
        (double) now.tv_sec +
        (double) now.tv_nsec / 1000000000.0;

    return true;
}


double calculate_mbps(uint64_t previous,
                      uint64_t current,
                      double elapsed)
{
    return ((double)(current - previous) * 8.0)
           / (elapsed * 1000000.0);
}


int main(int argc, char *argv[])
{
    const char *interface =
        argc > 1 ? argv[1] : "en0";

    TrafficStats previous = {0};
    TrafficStats current = {0};

    printf("========================================\n");
    printf("          AEGIS ARCANUM\n");
    printf("          OCULUS TELEMETRY\n");
    printf("========================================\n");

    printf("Interface: %s\n", interface);
    printf("Interval:  %d second(s)\n", SAMPLE_INTERVAL);
    printf("Mode:      Read-only monitoring\n");
    printf("Press CTRL+C to stop.\n\n");

    if (!get_traffic(interface, &previous))
    {
        fprintf(stderr,
                "[ERROR] Cannot inspect interface: %s\n",
                interface);

        return EXIT_FAILURE;
    }

    printf("%-12s %-15s %-15s\n",
           "Interface", "RX (Mbps)", "TX (Mbps)");

    printf("----------------------------------------\n");

    while (true)
    {
        sleep(SAMPLE_INTERVAL);

        if (!get_traffic(interface, &current))
        {
            fprintf(stderr,
                    "[ERROR] Interface unavailable.\n");

            return EXIT_FAILURE;
        }

        double elapsed =
            current.timestamp - previous.timestamp;

        if (elapsed <= 0 ||
            current.rx_bytes < previous.rx_bytes ||
            current.tx_bytes < previous.tx_bytes)
        {
            printf("[NOTICE] Counter reset or wrap.\n");

            previous = current;
            continue;
        }

        double download = calculate_mbps(
            previous.rx_bytes,
            current.rx_bytes,
            elapsed
        );

        double upload = calculate_mbps(
            previous.tx_bytes,
            current.tx_bytes,
            elapsed
        );

        printf("%-12s %-15.3f %-15.3f\n",
               interface, download, upload);

        fflush(stdout);

        previous = current;
    }

    return EXIT_SUCCESS;
}

