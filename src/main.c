#include <stdio.h>
#include <stdlib.h>
#include "scanner.h"

int main (int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <IP> <PORT>\n", argv[0]);
        return 1;
    }

    const char *target_ip = argv[1];
    int port = atoi(argv[2]);

    int status = scan_port(target_ip, port);

    if (status == 1) {
        printf("Le port [%d] est ouvert\n", port);
    }
    else if (status == 0) {
        printf("Le port [%d] est fermé\n", port);
    }
    else printf("Erreur de socket\n");

    return 0;
}