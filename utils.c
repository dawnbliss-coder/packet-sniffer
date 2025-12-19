//############## LLM Generated Code Begins ##############

#include "cshark.h"

// Free stored packets
void free_stored_packets() {
    if (g_stored_packets) {
        for (unsigned long i = 0; i < g_stored_count; i++) {
            if (g_stored_packets[i].data) {
                free(g_stored_packets[i].data);
            }
        }
        free(g_stored_packets);
        g_stored_packets = NULL;
    }
    g_stored_count = 0;
}

// Initialize packet storage for new session
void init_packet_storage() {
    free_stored_packets();
    g_stored_packets = (stored_packet_t *)calloc(MAX_PACKETS, sizeof(stored_packet_t));
    if (!g_stored_packets) {
        fprintf(stderr, "[C-Shark] Warning: Could not allocate memory for packet storage\n");
    }
    g_stored_count = 0;
}

// Store a packet
void store_packet(const struct pcap_pkthdr *h, const u_char *bytes) {
    if (!g_stored_packets || g_stored_count >= MAX_PACKETS) {
        return;
    }
    
    g_stored_packets[g_stored_count].header = *h;
    g_stored_packets[g_stored_count].data = (u_char *)malloc(h->caplen);
    
    if (g_stored_packets[g_stored_count].data) {
        memcpy(g_stored_packets[g_stored_count].data, bytes, h->caplen);
        g_stored_count++;
    }
}

// Helper function to identify port-based protocols
const char* identify_port(uint16_t port) {
    switch(port) {
        case 80: return "HTTP";
        case 443: return "HTTPS";
        case 53: return "DNS";
        case 21: return "FTP";
        case 22: return "SSH";
        case 23: return "Telnet";
        case 25: return "SMTP";
        case 110: return "POP3";
        case 143: return "IMAP";
        default: return NULL;
    }
}

// Helper function to print hex dump (first 64 bytes)
void print_hex_dump(const u_char *data, unsigned int len) {
    unsigned int i;
    unsigned int limit = (len > 64) ? 64 : len;
    
    for (i = 0; i < limit; i += 16) {
        for (unsigned int j = 0; j < 16; j++) {
            if (i + j < limit) {
                printf("%02X ", data[i + j]);
            } else {
                printf("   ");
            }
        }
        
        for (unsigned int j = 0; j < 16 && (i + j) < limit; j++) {
            unsigned char c = data[i + j];
            printf("%c", isprint(c) ? c : '.');
        }
        printf("\n");
    }
}

// Print full hex dump of entire packet
void print_full_hex_dump(const u_char *data, unsigned int len) {
    for (unsigned int i = 0; i < len; i += 16) {
        printf("%04X: ", i);
        
        for (unsigned int j = 0; j < 16; j++) {
            if (i + j < len) {
                printf("%02X ", data[i + j]);
            } else {
                printf("   ");
            }
        }
        
        printf(" | ");
        
        for (unsigned int j = 0; j < 16 && (i + j) < len; j++) {
            unsigned char c = data[i + j];
            printf("%c", isprint(c) ? c : '.');
        }
        printf("\n");
    }
}

// Get basic packet info for summary
void get_packet_summary(const struct pcap_pkthdr *h, const u_char *bytes, char *summary, size_t len) {
    if (h->caplen < sizeof(struct ether_header)) {
        snprintf(summary, len, "Invalid packet");
        return;
    }
    
    struct ether_header *eth = (struct ether_header *)bytes;
    uint16_t eth_type = ntohs(eth->ether_type);
    
    char proto[64] = "Unknown";
    char src[128] = "";
    char dst[128] = "";
    
    if (eth_type == ETHERTYPE_IP && h->caplen >= sizeof(struct ether_header) + sizeof(struct ip)) {
        struct ip *ip_hdr = (struct ip *)(bytes + sizeof(struct ether_header));
        inet_ntop(AF_INET, &(ip_hdr->ip_src), src, sizeof(src));
        inet_ntop(AF_INET, &(ip_hdr->ip_dst), dst, sizeof(dst));
        
        if (ip_hdr->ip_p == IPPROTO_TCP) snprintf(proto, sizeof(proto), "TCP");
        else if (ip_hdr->ip_p == IPPROTO_UDP) snprintf(proto, sizeof(proto), "UDP");
        else snprintf(proto, sizeof(proto), "IPv4");
    } else if (eth_type == ETHERTYPE_IPV6 && h->caplen >= sizeof(struct ether_header) + sizeof(struct ip6_hdr)) {
        struct ip6_hdr *ip6 = (struct ip6_hdr *)(bytes + sizeof(struct ether_header));
        inet_ntop(AF_INET6, &(ip6->ip6_src), src, sizeof(src));
        inet_ntop(AF_INET6, &(ip6->ip6_dst), dst, sizeof(dst));
        
        if (ip6->ip6_nxt == IPPROTO_TCP) snprintf(proto, sizeof(proto), "TCP");
        else if (ip6->ip6_nxt == IPPROTO_UDP) snprintf(proto, sizeof(proto), "UDP");
        else snprintf(proto, sizeof(proto), "IPv6");
    } else if (eth_type == ETHERTYPE_ARP) {
        snprintf(proto, sizeof(proto), "ARP");
    }
    
    snprintf(summary, len, "%s | %u bytes", proto, h->caplen);
}

// Detailed packet inspection
void inspect_packet_detail(unsigned long packet_num) {
    if (packet_num < 1 || packet_num > g_stored_count) {
        printf("[C-Shark] Invalid packet ID. Valid range: 1-%lu\n", g_stored_count);
        return;
    }
    
    unsigned long idx = packet_num - 1;
    const struct pcap_pkthdr *h = &g_stored_packets[idx].header;
    const u_char *bytes = g_stored_packets[idx].data;
    
    printf("\n");
    printf("==============================================================================\n");
    printf("                    DETAILED PACKET INSPECTION #%lu\n", packet_num);
    printf("==============================================================================\n\n");
    
    // Timestamp
    time_t sec = h->ts.tv_sec;
    struct tm tm;
    localtime_r(&sec, &tm);
    char timestr[64];
    strftime(timestr, sizeof(timestr), "%Y-%m-%d %H:%M:%S", &tm);
    
    printf("Capture Info:\n");
    printf("  Timestamp: %s.%06ld\n", timestr, (long)h->ts.tv_usec);
    printf("  Captured Length: %u bytes\n", h->caplen);
    printf("  Original Length: %u bytes\n\n", h->len);
    
    if (h->caplen < sizeof(struct ether_header)) {
        printf("Packet too short for analysis.\n");
        return;
    }
    
    // Layer 2 - Ethernet
    struct ether_header *eth = (struct ether_header *)bytes;
    printf("Layer 2 - Ethernet Header:\n");
    printf("  Destination MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
           eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);
    printf("  Source MAC:      %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
           eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
    printf("  EtherType:       0x%04X ", ntohs(eth->ether_type));
    
    uint16_t eth_type = ntohs(eth->ether_type);
    switch(eth_type) {
        case ETHERTYPE_IP: printf("(IPv4)\n\n"); break;
        case ETHERTYPE_IPV6: printf("(IPv6)\n\n"); break;
        case ETHERTYPE_ARP: printf("(ARP)\n\n"); break;
        default: printf("(Unknown)\n\n"); break;
    }
    
    // Layer 3 and above
    if (eth_type == ETHERTYPE_IP && h->caplen >= sizeof(struct ether_header) + sizeof(struct ip)) {
        struct ip *ip_hdr = (struct ip *)(bytes + sizeof(struct ether_header));
        int ip_hdr_len = ip_hdr->ip_hl * 4;
        
        printf("Layer 3 - IPv4 Header:\n");
        printf("  Version: %u\n", ip_hdr->ip_v);
        printf("  Header Length: %d bytes (%u words)\n", ip_hdr_len, ip_hdr->ip_hl);
        printf("  Type of Service: 0x%02X\n", ip_hdr->ip_tos);
        printf("  Total Length: %u bytes\n", ntohs(ip_hdr->ip_len));
        printf("  Identification: 0x%04X (%u)\n", ntohs(ip_hdr->ip_id), ntohs(ip_hdr->ip_id));
        printf("  Flags: 0x%X\n", (ntohs(ip_hdr->ip_off) >> 13) & 0x7);
        printf("  Fragment Offset: %u\n", ntohs(ip_hdr->ip_off) & 0x1FFF);
        printf("  Time to Live: %u\n", ip_hdr->ip_ttl);
        printf("  Protocol: %u ", ip_hdr->ip_p);
        
        switch(ip_hdr->ip_p) {
            case IPPROTO_TCP: printf("(TCP)\n"); break;
            case IPPROTO_UDP: printf("(UDP)\n"); break;
            case IPPROTO_ICMP: printf("(ICMP)\n"); break;
            default: printf("(Unknown)\n"); break;
        }
        
        printf("  Checksum: 0x%04X\n", ntohs(ip_hdr->ip_sum));
        
        char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(ip_hdr->ip_src), src_ip, sizeof(src_ip));
        inet_ntop(AF_INET, &(ip_hdr->ip_dst), dst_ip, sizeof(dst_ip));
        printf("  Source IP: %s\n", src_ip);
        printf("  Destination IP: %s\n\n", dst_ip);
        
        // Layer 4
        const u_char *l4_data = bytes + sizeof(struct ether_header) + ip_hdr_len;
        unsigned int l4_len = h->caplen - sizeof(struct ether_header) - ip_hdr_len;
        
        if (ip_hdr->ip_p == IPPROTO_TCP && l4_len >= sizeof(struct tcphdr)) {
            struct tcphdr *tcp = (struct tcphdr *)l4_data;
            
            printf("Layer 4 - TCP Header:\n");
            printf("  Source Port: %u\n", ntohs(tcp->th_sport));
            printf("  Destination Port: %u\n", ntohs(tcp->th_dport));
            printf("  Sequence Number: %u (0x%08X)\n", ntohl(tcp->th_seq), ntohl(tcp->th_seq));
            printf("  Acknowledgment Number: %u (0x%08X)\n", ntohl(tcp->th_ack), ntohl(tcp->th_ack));
            printf("  Data Offset: %u bytes (%u words)\n", tcp->th_off * 4, tcp->th_off);
            printf("  Flags: 0x%02X [", tcp->th_flags);
            if (tcp->th_flags & TH_FIN) printf("FIN ");
            if (tcp->th_flags & TH_SYN) printf("SYN ");
            if (tcp->th_flags & TH_RST) printf("RST ");
            if (tcp->th_flags & TH_PUSH) printf("PSH ");
            if (tcp->th_flags & TH_ACK) printf("ACK ");
            if (tcp->th_flags & TH_URG) printf("URG ");
            printf("]\n");
            printf("  Window Size: %u\n", ntohs(tcp->th_win));
            printf("  Checksum: 0x%04X\n", ntohs(tcp->th_sum));
            printf("  Urgent Pointer: %u\n\n", ntohs(tcp->th_urp));
            
            // Payload
            int tcp_hdr_len = tcp->th_off * 4;
            const u_char *payload = l4_data + tcp_hdr_len;
            unsigned int payload_len = l4_len - tcp_hdr_len;
            
            if (payload_len > 0) {
                printf("Layer 7 - Application Data:\n");
                printf("  Payload Length: %u bytes\n", payload_len);
                printf("  Data:\n");
                print_full_hex_dump(payload, payload_len);
                printf("\n");
            }
        } else if (ip_hdr->ip_p == IPPROTO_UDP && l4_len >= sizeof(struct udphdr)) {
            struct udphdr *udp = (struct udphdr *)l4_data;
            
            printf("Layer 4 - UDP Header:\n");
            printf("  Source Port: %u\n", ntohs(udp->uh_sport));
            printf("  Destination Port: %u\n", ntohs(udp->uh_dport));
            printf("  Length: %u bytes\n", ntohs(udp->uh_ulen));
            printf("  Checksum: 0x%04X\n\n", ntohs(udp->uh_sum));
            
            // Payload
            const u_char *payload = l4_data + sizeof(struct udphdr);
            unsigned int payload_len = l4_len - sizeof(struct udphdr);
            
            if (payload_len > 0) {
                printf("Layer 7 - Application Data:\n");
                printf("  Payload Length: %u bytes\n", payload_len);
                printf("  Data:\n");
                print_full_hex_dump(payload, payload_len);
                printf("\n");
            }
        }
    } else if (eth_type == ETHERTYPE_IPV6 && h->caplen >= sizeof(struct ether_header) + sizeof(struct ip6_hdr)) {
        // IPv6 HANDLING - THIS IS THE NEW CODE
        struct ip6_hdr *ip6_hdr = (struct ip6_hdr *)(bytes + sizeof(struct ether_header));
        
        printf("Layer 3 - IPv6 Header:\n");
        printf("  Version: %u\n", (ntohl(ip6_hdr->ip6_flow) >> 28) & 0xF);
        printf("  Traffic Class: %u\n", (ntohl(ip6_hdr->ip6_flow) >> 20) & 0xFF);
        printf("  Flow Label: 0x%05X\n", ntohl(ip6_hdr->ip6_flow) & 0xFFFFF);
        printf("  Payload Length: %u bytes\n", ntohs(ip6_hdr->ip6_plen));
        printf("  Next Header: %u ", ip6_hdr->ip6_nxt);
        
        switch(ip6_hdr->ip6_nxt) {
            case IPPROTO_TCP: printf("(TCP)\n"); break;
            case IPPROTO_UDP: printf("(UDP)\n"); break;
            case IPPROTO_ICMPV6: printf("(ICMPv6)\n"); break;
            default: printf("(Unknown)\n"); break;
        }
        
        printf("  Hop Limit: %u\n", ip6_hdr->ip6_hlim);
        
        char src6[INET6_ADDRSTRLEN], dst6[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &(ip6_hdr->ip6_src), src6, sizeof(src6));
        inet_ntop(AF_INET6, &(ip6_hdr->ip6_dst), dst6, sizeof(dst6));
        printf("  Source IP: %s\n", src6);
        printf("  Destination IP: %s\n\n", dst6);
        
        // Layer 4 for IPv6
        const u_char *l4_data = bytes + sizeof(struct ether_header) + sizeof(struct ip6_hdr);
        unsigned int l4_len = h->caplen - sizeof(struct ether_header) - sizeof(struct ip6_hdr);
        
        if (ip6_hdr->ip6_nxt == IPPROTO_TCP && l4_len >= sizeof(struct tcphdr)) {
            struct tcphdr *tcp = (struct tcphdr *)l4_data;
            
            printf("Layer 4 - TCP Header:\n");
            printf("  Source Port: %u\n", ntohs(tcp->th_sport));
            printf("  Destination Port: %u\n", ntohs(tcp->th_dport));
            printf("  Sequence Number: %u (0x%08X)\n", ntohl(tcp->th_seq), ntohl(tcp->th_seq));
            printf("  Acknowledgment Number: %u (0x%08X)\n", ntohl(tcp->th_ack), ntohl(tcp->th_ack));
            printf("  Data Offset: %u bytes (%u words)\n", tcp->th_off * 4, tcp->th_off);
            printf("  Flags: 0x%02X [", tcp->th_flags);
            if (tcp->th_flags & TH_FIN) printf("FIN ");
            if (tcp->th_flags & TH_SYN) printf("SYN ");
            if (tcp->th_flags & TH_RST) printf("RST ");
            if (tcp->th_flags & TH_PUSH) printf("PSH ");
            if (tcp->th_flags & TH_ACK) printf("ACK ");
            if (tcp->th_flags & TH_URG) printf("URG ");
            printf("]\n");
            printf("  Window Size: %u\n", ntohs(tcp->th_win));
            printf("  Checksum: 0x%04X\n", ntohs(tcp->th_sum));
            printf("  Urgent Pointer: %u\n\n", ntohs(tcp->th_urp));
            
            // Payload
            int tcp_hdr_len = tcp->th_off * 4;
            const u_char *payload = l4_data + tcp_hdr_len;
            unsigned int payload_len = l4_len - tcp_hdr_len;
            
            if (payload_len > 0) {
                printf("Layer 7 - Application Data:\n");
                printf("  Payload Length: %u bytes\n", payload_len);
                printf("  Data:\n");
                print_full_hex_dump(payload, payload_len);
                printf("\n");
            }
        } else if (ip6_hdr->ip6_nxt == IPPROTO_UDP && l4_len >= sizeof(struct udphdr)) {
            struct udphdr *udp = (struct udphdr *)l4_data;
            
            printf("Layer 4 - UDP Header:\n");
            printf("  Source Port: %u\n", ntohs(udp->uh_sport));
            printf("  Destination Port: %u\n", ntohs(udp->uh_dport));
            printf("  Length: %u bytes\n", ntohs(udp->uh_ulen));
            printf("  Checksum: 0x%04X\n\n", ntohs(udp->uh_sum));
            
            // Payload
            const u_char *payload = l4_data + sizeof(struct udphdr);
            unsigned int payload_len = l4_len - sizeof(struct udphdr);
            
            if (payload_len > 0) {
                printf("Layer 7 - Application Data:\n");
                printf("  Payload Length: %u bytes\n", payload_len);
                printf("  Data:\n");
                print_full_hex_dump(payload, payload_len);
                printf("\n");
            }
        }
    } else if (eth_type == ETHERTYPE_ARP) {
        if (h->caplen >= sizeof(struct ether_header) + sizeof(struct arphdr) + 2*ETH_ALEN + 2*sizeof(struct in_addr)) {
            const u_char *arp_ptr = bytes + sizeof(struct ether_header);
            struct arphdr *arp_hdr = (struct arphdr *)arp_ptr;
            
            const u_char *arp_data = arp_ptr + sizeof(struct arphdr);
            const u_char *sha = arp_data;
            const u_char *spa = arp_data + ETH_ALEN;
            const u_char *tha = spa + 4;
            const u_char *tpa = tha + ETH_ALEN;
            
            printf("Layer 3 - ARP Packet:\n");
            printf("  Hardware Type: %u\n", ntohs(arp_hdr->ar_hrd));
            printf("  Protocol Type: 0x%04X\n", ntohs(arp_hdr->ar_pro));
            printf("  Hardware Address Length: %u bytes\n", arp_hdr->ar_hln);
            printf("  Protocol Address Length: %u bytes\n", arp_hdr->ar_pln);
            
            uint16_t op = ntohs(arp_hdr->ar_op);
            printf("  Operation: %u ", op);
            if (op == ARPOP_REQUEST) printf("(Request)\n");
            else if (op == ARPOP_REPLY) printf("(Reply)\n");
            else printf("(Unknown)\n");
            
            printf("  Sender MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   sha[0], sha[1], sha[2], sha[3], sha[4], sha[5]);
            
            char sip[INET_ADDRSTRLEN], tip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, spa, sip, sizeof(sip));
            inet_ntop(AF_INET, tpa, tip, sizeof(tip));
            printf("  Sender IP: %s\n", sip);
            printf("  Target MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   tha[0], tha[1], tha[2], tha[3], tha[4], tha[5]);
            printf("  Target IP: %s\n\n", tip);
        }
    }
    
    // Full packet hex dump
    printf("Complete Packet Hex Dump (%u bytes):\n", h->caplen);
    printf("------------------------------------------------------------------------------\n");
    print_full_hex_dump(bytes, h->caplen);
    printf("==============================================================================\n");
}

void inspect_last_session() {
    if (!g_session_exists || g_stored_count == 0) {
        printf("\n[C-Shark] Error: No session has been run yet. Please start sniffing first.\n");
        return;
    }
    
    while (1) {
        printf("\n[C-Shark] Last Session Summary\n");
        printf("==============================================\n");
        printf("Total packets captured: %lu\n", g_stored_count);
        printf("Storage capacity: %d packets\n\n", MAX_PACKETS);
        
        if (g_stored_count >= MAX_PACKETS) {
            printf("Note: Storage limit reached. Only first %d packets were saved.\n\n", MAX_PACKETS);
        }
        
        printf("%-8s %-20s %-50s\n", "ID", "Timestamp", "Summary");
        printf("--------------------------------------------------------------------------------\n");
        
        for (unsigned long i = 0; i < g_stored_count; i++) {
            time_t sec = g_stored_packets[i].header.ts.tv_sec;
            struct tm tm;
            localtime_r(&sec, &tm);
            char timestr[32];
            strftime(timestr, sizeof(timestr), "%H:%M:%S", &tm);
            
            char summary[256];
            get_packet_summary(&g_stored_packets[i].header, g_stored_packets[i].data, summary, sizeof(summary));
            
            printf("%-8lu %-20s %-50s\n", i + 1, timestr, summary);
        }
        
        printf("\n[C-Shark] Enter packet ID to inspect");
        
        char line[128];
        if (!fgets(line, sizeof(line), stdin)) {
            return;
        }
        
        line[strcspn(line, "\r\n")] = 0;
        if (strlen(line) == 0) continue;
        
        char *endptr = NULL;
        long packet_id = strtol(line, &endptr, 10);
        
        if (endptr == line) {
            printf("Invalid input. Please enter a number.\n");
            continue;
        }
        
        if (packet_id < 1 || packet_id > (long)g_stored_count) {
            printf("Invalid packet ID. Valid range: 1-%lu\n", g_stored_count);
            continue;
        }
        
        inspect_packet_detail((unsigned long)packet_id);
        
        printf("\nPress Enter to continue...");
        fgets(line, sizeof(line), stdin);
    }
}

//############## LLM Generated Code Ends ################
