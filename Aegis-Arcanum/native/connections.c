
#define _DARWIN_C_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <limits.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <libproc.h>
#include <sys/proc_info.h>

#define MAX_PIDS 4096


static void inspect_process(int pid)
{
    char name[256] = "Unknown";

    proc_name(pid, name, sizeof(name));

    int bytes = proc_pidinfo(
        pid,
        PROC_PIDLISTFDS,
        0,
        NULL,
        0
    );

    if (bytes <= 0 ||
        bytes > INT_MAX / 2)
    {
        return;
    }

    int capacity = bytes * 2;

    struct proc_fdinfo *fds =
        malloc((size_t) capacity);

    if (fds == NULL)
    {
        return;
    }

    bytes = proc_pidinfo(
        pid,
        PROC_PIDLISTFDS,
        0,
        fds,
        capacity
    );

    if (bytes <= 0)
    {
        free(fds);
        return;
    }

    size_t count =
        (size_t) bytes / sizeof(*fds);

    for (size_t i = 0; i < count; i++)
    {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET)
        {
            continue;
        }

        struct socket_fdinfo socket_info = {0};

        int result = proc_pidfdinfo(
            pid,
            fds[i].proc_fd,
            PROC_PIDFDSOCKETINFO,
            &socket_info,
            sizeof(socket_info)
        );

        if (result != (int) sizeof(socket_info))
        {
            continue;
        }

        if (socket_info.psi.soi_kind != SOCKINFO_TCP)
        {
            continue;
        }

        const struct tcp_sockinfo *tcp =
            &socket_info.psi.soi_proto.pri_tcp;

        const struct in_sockinfo *ip =
            &tcp->tcpsi_ini;

        const char *state;

        if (tcp->tcpsi_state == TSI_S_ESTABLISHED)
        {
            state = "ESTABLISHED";
        }
        else if (tcp->tcpsi_state == TSI_S_LISTEN)
        {
            state = "LISTEN";
        }
        else
        {
            continue;
        }

        char local[INET6_ADDRSTRLEN];
        char remote[INET6_ADDRSTRLEN];

        int family = socket_info.psi.soi_family;

        const void *local_addr;
        const void *remote_addr;

        if (family == AF_INET)
        {
            local_addr =
                &ip->insi_laddr.ina_46.i46a_addr4;

            remote_addr =
                &ip->insi_faddr.ina_46.i46a_addr4;
        }
        else if (family == AF_INET6)
        {
            local_addr =
                &ip->insi_laddr.ina_6;

            remote_addr =
                &ip->insi_faddr.ina_6;
        }
        else
        {
            continue;
        }

        if (!inet_ntop(
                family, local_addr,
                local, sizeof(local)) ||
            !inet_ntop(
                family, remote_addr,
                remote, sizeof(remote)))
        {
            continue;
        }

        unsigned int local_port =
            ntohs((uint16_t) ip->insi_lport);

        unsigned int remote_port =
            ntohs((uint16_t) ip->insi_fport);

        printf(
            "\nProcess: %s\n"
            "PID:     %d\n"
            "Local:   [%s]:%u\n"
            "Remote:  [%s]:%u\n"
            "State:   %s\n",
            name,
            pid,
            local,
            local_port,
            remote,
            remote_port,
            state
        );
    }

    free(fds);
}


int main(void)
{
    int pids[MAX_PIDS] = {0};

    printf("========================================\n");
    printf("          AEGIS ARCANUM\n");
    printf("          OCULUS CONNECTIONS\n");
    printf("========================================\n");

    printf("Mode: Read-only socket inspection\n");
    printf("Scope: Current user processes\n");

    int bytes = proc_listpids(
        PROC_UID_ONLY,
        getuid(),
        pids,
        sizeof(pids)
    );

    if (bytes <= 0)
    {
        fprintf(stderr,
                "[ERROR] Cannot enumerate processes.\n");

        return EXIT_FAILURE;
    }

    if (bytes == (int) sizeof(pids))
    {
        fprintf(stderr,
                "[NOTICE] Process list may be incomplete.\n");
    }

    size_t count =
        (size_t) bytes / sizeof(pids[0]);

    for (size_t i = 0; i < count; i++)
    {
        if (pids[i] > 0)
        {
            inspect_process(pids[i]);
        }
    }

    printf("\n[OCULUS] Inspection complete.\n");

    return EXIT_SUCCESS;
}

