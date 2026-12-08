
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>

int main(void)
{
    struct ifaddrs *interfaces = NULL;
    struct ifaddrs *current = NULL;

    char address[INET6_ADDRSTRLEN];

    printf("========================================\n");
    printf("          AEGIS ARCANUM\n");
    printf("          v0.2.1 OCULUS\n");
    printf("========================================\n\n");

    if (getifaddrs(&interfaces) == -1)
    {
        perror("getifaddrs");
        return EXIT_FAILURE;
    }

    printf("%-12s %-8s %-8s %s\n",
           "Interface", "Protocol", "Status", "Address");

    printf("----------------------------------------\n");

    for (current = interfaces;
         current != NULL;
         current = current->ifa_next)
    {
        if (current->ifa_addr == NULL)
        {
            continue;
        }

        int family = current->ifa_addr->sa_family;

        const void *source = NULL;
        const char *protocol = NULL;

        if (family == AF_INET)
        {
            struct sockaddr_in *ipv4 =
                (struct sockaddr_in *) current->ifa_addr;

            source = &ipv4->sin_addr;
            protocol = "IPv4";
        }
        else if (family == AF_INET6)
        {
            struct sockaddr_in6 *ipv6 =
                (struct sockaddr_in6 *) current->ifa_addr;

            source = &ipv6->sin6_addr;
            protocol = "IPv6";
        }
        else
        {
            continue;
        }

        if (inet_ntop(family, source,
                      address, sizeof(address)) == NULL)
        {
            continue;
        }

        const char *status =
            (current->ifa_flags & IFF_UP)
            ? "UP"
            : "DOWN";

        printf("%-12s %-8s %-8s %s\n",
               current->ifa_name,
               protocol,
               status,
               address);
    }

    freeifaddrs(interfaces);

    printf("\n[OCULUS] Inspection complete.\n");
    printf("[OCULUS] Read-only operation.\n");

    return EXIT_SUCCESS;
}
