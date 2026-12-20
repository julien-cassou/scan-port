#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <stdbool.h>
#include <string.h>
#include "scanner.h"

#define N 8

const int TOP_100_PORTS[100] = {
    7, 20, 21, 22, 23, 25, 43, 53, 67, 68,
    69, 79, 80, 81, 88, 110, 111, 119, 123, 135,
    137, 138, 139, 143, 161, 162, 179, 389, 443, 445,
    465, 500, 514, 515, 520, 543, 544, 548, 554, 587,
    631, 636, 808, 873, 989, 990, 993, 995, 1025, 1080,
    1194, 1433, 1434, 1521, 1723, 2049, 2082, 2083, 2181, 2222,
    3000, 3128, 3306, 3389, 4369, 4500, 5000, 5060, 5432, 5672,
    5900, 5901, 6000, 6379, 6667, 7001, 8000, 8008, 8080, 8081,
    8443, 8500, 8888, 9000, 9042, 9092, 9100, 9200, 9300, 9418,
    10000, 11211, 15672, 25565, 27017, 27018, 28017, 50000, 51820, 65535
};
const int NUM_TOP_100 = 100;


const char help[] = 
    "NAME\n"
    "       scan-port - Multithreaded TCP port scanner with banner grabbing\n"
    "\n"
    "SYNOPSIS\n"
    "       ./scan-port <IP>\n"
    "       ./scan-port <IP> -p\n"
    "       ./scan-port <IP> --json\n"
    "       ./scan-port <IP> -p --json\n"
    "       ./scan-port <IP> [Port_start] [Port_end]\n"
    "       ./scan-port <IP> [Port_start] [Port_end] --json\n"
    "\n"
    "DESCRIPTION\n"
    "       scan-port is a network diagnostic tool inspired by Nmap.\n"
    "       It attempts to establish a TCP connection on the specified ports,\n"
    "       then sends an HTTP HEAD request to retrieve and display the banner\n"
    "       of the active service.\n"
    "\n"
    "OPTIONS\n"
    "       <IP>                    Target IPv4 address to scan.\n"
    "       -p                      Scans only the top 100 most common ports.\n"
    "       --json                  Output results in JSON format and progress on stderr.\n"
    "       [Port_start] [Port_end] Scans a specific port range, from\n"
    "                               Port_start up to Port_end inclusive.\n"
    "\n"
    "EXAMPLES\n"
    "       Scan the top 100 most common ports on a local machine:\n"
    "           ./scan-port 127.0.0.1 -p\n"
    "\n"
    "       Complete scan of privileged ports (1 to 1024) on a router:\n"
    "           ./scan-port 192.168.1.254 1 1024\n"
    "\n"
    "       Scan a single specific port (port 8080):\n"
    "           ./scan-port 10.0.0.1 8080 8080\n"
    "\n"
    "       Scan the top 100 most common ports on a local machine, and output the results as JSON:\n"
    "           ./scan-port 127.0.0.1 -p --json | jq\n"
    "\n"
    "AUTHOR\n"
    "       Written by Julien Cassou for a network exploration project.\n";



// Struct for each threads
typedef struct {
    const char *target_ip;
    int start_port;
    int end_port;
    int thread_id;
    bool mode;
    bool mode_json;
} ThreadArgs;

typedef enum {CLOSED, OPEN} port_state;


typedef struct {
    int port;
    port_state state;
    char *bannerJson;
} JsonData;

JsonData *tab_json;


void* scan_worker(void *arg) {
    ThreadArgs *args = (ThreadArgs *)arg;
    char banner[512];
    const int b_size = sizeof(banner);
    JsonData js;

    for (int i = args->start_port + args->thread_id; i <= args->end_port; i += N) {
        int status;
        int current_port;
        int id_json;

        if (args->mode == true) {
            current_port = TOP_100_PORTS[i];
            id_json = i;
        } else {
            current_port = i;
            id_json = current_port - args->start_port;
        } 
        js.port = current_port;
    
        status = scan_port(args->target_ip, current_port, banner, b_size);
        
        
        if (status == 1) {
            js.state = OPEN;
            js.bannerJson = strdup(banner);

            if (!args->mode_json) {
                printf("PORT [%d] OPEN - %s\n", current_port, banner);
            }

        }
        else {
            js.state = CLOSED;
            js.bannerJson = NULL;
        }
        tab_json[id_json] = js;
    }
    
    return NULL;
}


static void print_json_string(const char *s) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"':  printf("\\\""); break;
            case '\\': printf("\\\\"); break;
            case '\n': printf("\\n"); break;
            case '\r': printf("\\r"); break;
            case '\t': printf("\\t"); break;
            default:
                if (*p < 0x20) printf("\\u%04x", *p);
                else putchar(*p);
        }
    }
    putchar('"');
}

void print_json(const char *target_ip, JsonData *results, int n) {
    printf("{\n  \"host\": ");
    print_json_string(target_ip);
    printf(",\n  \"results\": [\n");
    for (int i = 0; i < n; i++) {
        printf("    {\"port\": %d, \"state\": \"%s\", \"banner\": ",
               results[i].port,
               results[i].state == OPEN ? "open" : "closed");
        if (results[i].bannerJson)
            print_json_string(results[i].bannerJson);
        else
            printf("null");
        printf("}%s\n", i + 1 < n ? "," : "");
    }
    printf("  ]\n}\n");
}


int main (int argc, char *argv[]) {
    if (argc < 2) {
        printf("./scan-port help || ./scan-port -h --- show commands\n");
        return 1;
    }

    if (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "-h") == 0) {
        printf("%s", help);
        return 0;
    }

    const char *target_ip = argv[1];
    pthread_t ptd[N];
    ThreadArgs t_args[N];

    fprintf(stderr ,"Starting scan on %s with %d threads...\n", target_ip, N);

    bool mode_top_ports = false;
    bool mode_json = false;
    int start_port = 1;
    int end_port = 1024;
    int nb_ports_arg = 0;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0) {
            mode_top_ports = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            mode_json = true;
        } else if (nb_ports_arg == 0) {
            start_port = atoi(argv[i]);
            end_port = start_port;
            nb_ports_arg++;
        } else if (nb_ports_arg == 1) {
            end_port = atoi(argv[i]);
            nb_ports_arg++;
        }
    }

    int N_P = NUM_TOP_100;
    if (! mode_top_ports) {
        N_P = end_port - start_port + 1;
    }

    tab_json = malloc(N_P * sizeof(JsonData));

    for (int i = 0; i < N; i++) {
        t_args[i].target_ip = target_ip;
        t_args[i].thread_id = i; 
        t_args[i].mode_json = mode_json;
        
        if (mode_top_ports) {
            t_args[i].mode = true;
            t_args[i].start_port = 0;
            t_args[i].end_port = NUM_TOP_100 - 1;
        } else {
            t_args[i].mode = false;
            t_args[i].start_port = start_port;
            t_args[i].end_port = end_port;
        }

        if (pthread_create(&ptd[i], NULL, scan_worker, &t_args[i]) != 0) {
            perror("Erreur lors de la création du Thread !\n");
        }
    }

    for (int i = 0; i < N; i++) {
        pthread_join(ptd[i], NULL);
    }

    if (mode_json) {
        print_json(target_ip, tab_json, N_P);
    }

    fprintf(stderr ,"Scan finished.\n");
   

    // Memory liberation 
    for (int i = 0; i < N_P; i++) {
        free(tab_json[i].bannerJson);
    }

    free(tab_json);
    return 0;
}