
#define _DARWIN_C_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "network.h"


static void json_string(const char *value)
{
    putchar('"');

    for (const unsigned char *p =
         (const unsigned char *) value; *p; p++)
    {
        if (*p == '"' || *p == '\\')
        {
            putchar('\\');
            putchar(*p);
        }
        else if (*p < 32)
        {
            printf("\\u%04x", (unsigned int) *p);
        }
        else
        {
            putchar(*p);
        }
    }

    putchar('"');
}


int main(int argc, char *argv[])
{
    bool json_mode = false;
    bool first = true;

    if (argc == 2 &&
        strcmp(argv[1], "--json") == 0)
    {
        json_mode = true;
    }
    else if (argc != 1)
    {
        fprintf(stderr,
                "Usage: %s [--json]\n", argv[0]);

        return EXIT_FAILURE;
    }

    struct ifaddrs *interfaces = NULL;
    struct ifaddrs *current = NULL;

    char address[INET6_ADDRSTRLEN];

    if (getifaddrs(&interfaces) == -1)
    {
        perror("getifaddrs");
        return EXIT_FAILURE;
    }

    if (json_mode)
    {
        printf("{\"module\":\"Oculus\","
               "\"interfaces\":[\n");
    }
    else
    {
        printf("====================================\n");
        printf("       AEGIS ARCANUM - OCULUS\n");
        printf("====================================\n");

        printf("%-12s %-8s %-8s %s\n",
               "Interface",
               "Protocol",
               "Status",
               "Address");
    }

    for (current = interfaces;
         current != NULL;
         current = current->ifa_next)
    {
        if (current->ifa_addr == NULL)
        {
            continue;
        }

        int family =
            current->ifa_addr->sa_family;

        const void *source = NULL;
        const char *protocol = NULL;

        if (family == AF_INET)
        {
            struct sockaddr_in *ipv4 =
                (struct sockaddr_in *)
                current->ifa_addr;

            source = &ipv4->sin_addr;
            protocol = "IPv4";
        }
        else if (family == AF_INET6)
        {
            struct sockaddr_in6 *ipv6 =
                (struct sockaddr_in6 *)
                current->ifa_addr;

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
            ? "UP" : "DOWN";

        if (json_mode)
        {
            if (!first)
            {
                printf(",\n");
            }

            printf("  {\"name\":");
            json_string(current->ifa_name);

            printf(",\"protocol\":");
            json_string(protocol);

            printf(",\"status\":");
            json_string(status);

            printf(",\"address\":");
            json_string(address);

            printf("}");

            first = false;
        }
        else
        {
            printf("%-12s %-8s %-8s %s\n",
                   current->ifa_name,
                   protocol,
                   status,
                   address);
        }
    }

    freeifaddrs(interfaces);

    if (json_mode)
    {
        printf("\n]}\n");
    }
    else
    {
        printf("\n[OCULUS] Inspection complete.\n");
    }

    return EXIT_SUCCESS;
}

