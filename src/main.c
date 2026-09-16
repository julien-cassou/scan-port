#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
#include "scanner.h"

int main (int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <IP> [Port_start] [Port_end]\n", argv[0]);
        return 1;
    }

    const char *target_ip = argv[1];
    int start_port = (argc > 2) ? atoi(argv[2]) : 1;
    int end_port = (argc > 3) ? atoi(argv[3]) : 1024;

   
    const int N = 8;
    pid_t pids[N];

    char banner[100];
    const int b_size = sizeof(banner);

    // Scanning ...
    for (int it = 0; it < N; it++) {
        pid_t spid = fork();
        if (spid < 0 ) {
            fprintf(stderr, "Error, fork failed !\n");
            return 0;
        }

        if (spid == 0) {
            for (int i = start_port + it; i <= end_port; i += N) {
                int status = scan_port(target_ip, i, banner, b_size);
            
                if (status == 1) {
                    printf("PORT [%d] OPEN - %s\n", i, banner);
                }
            }
            exit(0);
        }

        else pids[it] = spid;
    }

    for (int id = 0; id < N; id++) {
        waitpid(pids[id], NULL, 0);
    }

    return 0;
}