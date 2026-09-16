#include "scanner.h"

// Includes générale
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <sys/time.h>

void banner_to_line(char *buffer) {
    for (int i = 0; buffer[i] != '\0'; i++) {
        if(buffer[i] == '\n' || buffer[i] == '\r') buffer[i] = ' ';
    }
}

int scan_port(const char* ip, int port, char *banner, int b_size) { 
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        fprintf(stderr, "Erreur lors de la création du socket (scan_port)\n");
        return -1;
    }

    struct sockaddr_in addr;

    // Init of the socket
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    // Timer
    struct timeval timeout;
    timeout.tv_sec = 2;
    timeout.tv_usec = 0;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    
    int res = connect(sockfd, (const struct sockaddr*) &addr, sizeof (addr));
    
    if (res == -1) {
        close(sockfd);
        return 0;
    }

    const char *msg = "HEAD / HTTP/1.0\r\n\r\n"; 
    send(sockfd, msg, strlen(msg), 0);

    // Banner
    if (banner != NULL) {
        memset(banner, 0, b_size);
    }

    int rep = recv(sockfd, banner, b_size - 1, 0);
    if (rep <= 0) {
        close(sockfd);
        return 1;
    }

    banner[rep] = '\0';
    banner_to_line(banner);

    close(sockfd);
    return 1;
}