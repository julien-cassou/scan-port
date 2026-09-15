#include "scanner.h"

// Includes générale
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdio.h>

int scan_port(const char* ip, int port) { 
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        fprintf(stderr, "Erreur lors de la création du socket (scan_port)\n");
        return EXIT_FAILURE;
    }

    struct sockaddr_in addr;

    // Initialisation du socket
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    
    int res = connect(sockfd, (const struct sockaddr*) &addr, sizeof (addr));
    
    close(sockfd);

    if (res == -1) {
        return 0;
    }

    return 1;
}