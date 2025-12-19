//############## LLM Generated Code Begins ##############

#ifndef CSHARK_H
#define CSHARK_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/if_arp.h>
#include <arpa/inet.h>
#include <time.h>
#include <signal.h>
#include <errno.h>
#include <netinet/if_ether.h>
#include <ctype.h>

// Constants
#define LINE_SZ 1024
#define SNAPLEN 65535
#define PROMISC 1
#define TIMEOUT_MS 1000
#define MAX_PACKETS 10000

// Define ETH_ALEN if not already defined (for macOS compatibility)
#ifndef ETH_ALEN
#define ETH_ALEN 6
#endif

// Structure to store packet data
typedef struct {
    struct pcap_pkthdr header;
    u_char *data;
} stored_packet_t;

// Global variables (extern declarations)
extern pcap_t *g_handle;
extern unsigned long g_packet_id;
extern stored_packet_t *g_stored_packets;
extern unsigned long g_stored_count;
extern int g_session_exists;

// Function declarations from capture.c
void packet_handler(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes);
void sniffing(char *dev_name, char *filter);
static void handle_sigint(int signo);

// Function declarations from utils.c
void free_stored_packets();
void init_packet_storage();
void store_packet(const struct pcap_pkthdr *h, const u_char *bytes);
const char* identify_port(uint16_t port);
void print_hex_dump(const u_char *data, unsigned int len);
void print_full_hex_dump(const u_char *data, unsigned int len);
void get_packet_summary(const struct pcap_pkthdr *h, const u_char *bytes, char *summary, size_t len);
void inspect_packet_detail(unsigned long packet_num);
void inspect_last_session();

#endif // CSHARK_H

//############## LLM Generated Code Ends ################
