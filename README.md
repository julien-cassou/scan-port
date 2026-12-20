# scan-port

Multithreaded TCP port scanner in C, with banner grabbing and JSON output.

I built this project to put into practice what I learned about threads and processes in my third-year Systems course. I found the topic interesting and wanted to test it on a real use case instead of only doing course exercises.

Inspired by Nmap, a port scanner turned out to be a good fit: scanning ports one by one is slow, and splitting the work between threads makes the gain easy to see.

## Features

- 8 threads scanning in parallel
- Top 100 most common ports, or a custom port range
- Banner grabbing: sends an HTTP HEAD request and displays the service banner
- JSON output mode, with progress messages on stderr so the JSON stays clean

## Build

Requires `gcc` and `make` on Linux.

```bash
    make
```

This produces the `scan-port` binary.

## Usage

Scan the top 100 most common ports:

    ./scan-port 127.0.0.1 -p

Scan a specific port range:

    ./scan-port 192.168.1.254 1 1024

Output the results as JSON, for example to process them with `jq`:

    ./scan-port 127.0.0.1 -p --json | jq

Example output:

    Starting scan on 127.0.0.1 with 8 threads...
    PORT [22] OPEN - SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4
    PORT [80] OPEN - HTTP/1.1 200 OK  Server: openresty
    Scan finished.

## How it works

The ports to scan are split between 8 threads: each thread handles every 8th port, starting from its own offset. Results are stored in an array where each port has a fixed position (its index in the top-100 list, or its offset in the scanned range). 
Since no two threads ever write to the same position, no mutex is needed on the results, and the output comes out sorted for free.

For each open port, the scanner sends an HTTP HEAD request and reads the banner sent back by the service. In JSON mode, banners are stored and printed at the end, with proper escaping of quotes and control characters.

## Limitations

- IPv4 only, no hostname resolution
- The banner request is plain HTTP, so TLS ports answer with an error message instead of their real banner
- Closed and filtered ports are not distinguished
- Fixed connection timeout

## License

MIT