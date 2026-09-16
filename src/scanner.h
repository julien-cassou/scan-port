#ifndef SCANNER_H
#define SCANNER_H

int scan_port(const char* ip, int port, char *banner, int b_size);
void banner_to_line(char *buffer);

#endif
