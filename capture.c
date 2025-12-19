//############## LLM Generated Code Begins ##############
#include "cshark.h"

static void handle_sigint(int signo) {
    (void)signo;
    if (g_handle) {
        pcap_breakloop(g_handle);
    }
}

void packet_handler(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes){
    (void)user;
    g_packet_id++;
    
    // Store the packet
    store_packet(h, bytes);

    time_t sec = h->ts.tv_sec;
    struct tm tm;
    localtime_r(&sec, &tm);
    char timestr[64];
    strftime(timestr, sizeof(timestr), "%Y-%m-%d %H:%M:%S", &tm);

    printf("-----------------------------------------\n");
    printf("Packet #%lu | Timestamp: %s.%06ld | Length: %u bytes\n", 
           g_packet_id, timestr, (long)h->ts.tv_usec, (unsigned)h->caplen);

    if (h->caplen < sizeof(struct ether_header)) {
        printf("Packet too short for Ethernet header\n");
        return;
    }

    struct ether_header *eth = (struct ether_header *)bytes;

    printf("L2 (Ethernet): Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x | "
           "Src MAC: %02x:%02x:%02x:%02x:%02x:%02x |\n",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
           eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5],
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
           eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);

    uint16_t eth_type = ntohs(eth->ether_type);
    switch (eth_type) {
        case ETHERTYPE_IP: {
            printf("EtherType: IPv4 (0x0800)\n");

            if (h->caplen < sizeof(struct ether_header) + sizeof(struct ip)) break;
            struct ip *ip_hdr = (struct ip *)(bytes + sizeof(struct ether_header));
            char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &(ip_hdr->ip_src), src_ip, sizeof(src_ip));
            inet_ntop(AF_INET, &(ip_hdr->ip_dst), dst_ip, sizeof(dst_ip));

            printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: ",
                src_ip, dst_ip);
            
            int ip_hdr_len = ip_hdr->ip_hl * 4;
            
            switch (ip_hdr->ip_p) {
                case IPPROTO_TCP:  printf("TCP (6)"); break;
                case IPPROTO_UDP:  printf("UDP (17)"); break;
                case IPPROTO_ICMP: printf("ICMP (1)"); break;
                default:           printf("Unknown (%d)", ip_hdr->ip_p); break;
            }
            printf(" | TTL: %d\n", ip_hdr->ip_ttl);
            printf("ID: 0x%X | Total Length: %d | Header Length: %d bytes\n",
                ntohs(ip_hdr->ip_id),
                ntohs(ip_hdr->ip_len),
                ip_hdr_len);

            const u_char *l4_data = bytes + sizeof(struct ether_header) + ip_hdr_len;
            unsigned int l4_len = h->caplen - sizeof(struct ether_header) - ip_hdr_len;
            
            if (ip_hdr->ip_p == IPPROTO_TCP && l4_len >= sizeof(struct tcphdr)) {
                struct tcphdr *tcp = (struct tcphdr *)l4_data;
                uint16_t src_port = ntohs(tcp->th_sport);
                uint16_t dst_port = ntohs(tcp->th_dport);
                
                printf("L4 (TCP): Src Port: %u", src_port);
                const char *src_proto = identify_port(src_port);
                if (src_proto) printf(" (%s)", src_proto);
                
                printf(" | Dst Port: %u", dst_port);
                const char *dst_proto = identify_port(dst_port);
                if (dst_proto) printf(" (%s)", dst_proto);
                
                printf(" | Seq: %u | Ack: %u\n", ntohl(tcp->th_seq), ntohl(tcp->th_ack));
                
                printf("Flags: [");
                int flag_count = 0;
                if (tcp->th_flags & TH_FIN) { if (flag_count++) printf(","); printf("FIN"); }
                if (tcp->th_flags & TH_SYN) { if (flag_count++) printf(","); printf("SYN"); }
                if (tcp->th_flags & TH_RST) { if (flag_count++) printf(","); printf("RST"); }
                if (tcp->th_flags & TH_PUSH) { if (flag_count++) printf(","); printf("PSH"); }
                if (tcp->th_flags & TH_ACK) { if (flag_count++) printf(","); printf("ACK"); }
                if (tcp->th_flags & TH_URG) { if (flag_count++) printf(","); printf("URG"); }
                printf("]\n");
                
                printf("Window: %u | Checksum: 0x%04X | Header Length: %d bytes\n",
                    ntohs(tcp->th_win), ntohs(tcp->th_sum), tcp->th_off * 4);
                
                int tcp_hdr_len = tcp->th_off * 4;
                const u_char *payload = l4_data + tcp_hdr_len;
                unsigned int payload_len = l4_len - tcp_hdr_len;
                
                if (payload_len > 0) {
                    printf("L7 (Payload): ");
                    const char *app_proto = dst_proto ? dst_proto : (src_proto ? src_proto : "Unknown");
                    if (dst_port == 443 || src_port == 443) {
                        printf("Identified as HTTPS/TLS on port 443");
                    } else if (dst_port == 80 || src_port == 80) {
                        printf("Identified as HTTP on port 80");
                    } else {
                        printf("Identified as %s", app_proto);
                    }
                    printf(" - %u bytes\n", payload_len);
                    printf("Data (first %u bytes):\n", (payload_len > 64) ? 64 : payload_len);
                    print_hex_dump(payload, payload_len);
                }
            }
            else if (ip_hdr->ip_p == IPPROTO_UDP && l4_len >= sizeof(struct udphdr)) {
                struct udphdr *udp = (struct udphdr *)l4_data;
                uint16_t src_port = ntohs(udp->uh_sport);
                uint16_t dst_port = ntohs(udp->uh_dport);
                
                printf("L4 (UDP): Src Port: %u", src_port);
                const char *src_proto = identify_port(src_port);
                if (src_proto) printf(" (%s)", src_proto);
                
                printf(" | Dst Port: %u", dst_port);
                const char *dst_proto = identify_port(dst_port);
                if (dst_proto) printf(" (%s)", dst_proto);
                
                printf(" | Length: %u | Checksum: 0x%04X\n",
                    ntohs(udp->uh_ulen), ntohs(udp->uh_sum));
                
                const u_char *payload = l4_data + sizeof(struct udphdr);
                unsigned int payload_len = l4_len - sizeof(struct udphdr);
                
                if (payload_len > 0) {
                    printf("L7 (Payload): ");
                    const char *app_proto = dst_proto ? dst_proto : (src_proto ? src_proto : "Unknown");
                    if (dst_port == 53 || src_port == 53) {
                        printf("Identified as DNS on port 53");
                    } else {
                        printf("Identified as %s", app_proto);
                    }
                    printf(" - %u bytes\n", payload_len);
                    printf("Data (first %u bytes):\n", (payload_len > 64) ? 64 : payload_len);
                    print_hex_dump(payload, payload_len);
                }
            }
            
            break;
        }
        case ETHERTYPE_IPV6: {
            printf("EtherType: IPv6 (0x86DD)\n");

            if (h->caplen < sizeof(struct ether_header) + sizeof(struct ip6_hdr)) break;
            struct ip6_hdr *ip6_hdr = (struct ip6_hdr *)(bytes + sizeof(struct ether_header));
            char src6[INET6_ADDRSTRLEN], dst6[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &(ip6_hdr->ip6_src), src6, sizeof(src6));
            inet_ntop(AF_INET6, &(ip6_hdr->ip6_dst), dst6, sizeof(dst6));

            printf("L3 (IPv6): Src IP: %s | Dst IP: %s | Next Header: ",
                src6, dst6);
            switch (ip6_hdr->ip6_nxt) {
                case IPPROTO_TCP: printf("TCP (6)"); break;
                case IPPROTO_UDP: printf("UDP (17)"); break;
                default:          printf("Other (%d)", ip6_hdr->ip6_nxt); break;
            }
            printf(" | Hop Limit: %d\n", ip6_hdr->ip6_hlim);
            printf("Traffic Class: %d | Flow Label: 0x%05X | Payload Length: %d\n",
                (ntohl(ip6_hdr->ip6_flow) >> 20) & 0xFF,
                ntohl(ip6_hdr->ip6_flow) & 0xFFFFF,
                ntohs(ip6_hdr->ip6_plen));

            const u_char *l4_data = bytes + sizeof(struct ether_header) + sizeof(struct ip6_hdr);
            unsigned int l4_len = h->caplen - sizeof(struct ether_header) - sizeof(struct ip6_hdr);
            
            if (ip6_hdr->ip6_nxt == IPPROTO_TCP && l4_len >= sizeof(struct tcphdr)) {
                struct tcphdr *tcp = (struct tcphdr *)l4_data;
                uint16_t src_port = ntohs(tcp->th_sport);
                uint16_t dst_port = ntohs(tcp->th_dport);
                
                printf("L4 (TCP): Src Port: %u", src_port);
                const char *src_proto = identify_port(src_port);
                if (src_proto) printf(" (%s)", src_proto);
                
                printf(" | Dst Port: %u", dst_port);
                const char *dst_proto = identify_port(dst_port);
                if (dst_proto) printf(" (%s)", dst_proto);
                
                printf(" | Seq: %u | Ack: %u\n", ntohl(tcp->th_seq), ntohl(tcp->th_ack));
                
                printf("Flags: [");
                int flag_count = 0;
                if (tcp->th_flags & TH_FIN) { if (flag_count++) printf(","); printf("FIN"); }
                if (tcp->th_flags & TH_SYN) { if (flag_count++) printf(","); printf("SYN"); }
                if (tcp->th_flags & TH_RST) { if (flag_count++) printf(","); printf("RST"); }
                if (tcp->th_flags & TH_PUSH) { if (flag_count++) printf(","); printf("PSH"); }
                if (tcp->th_flags & TH_ACK) { if (flag_count++) printf(","); printf("ACK"); }
                if (tcp->th_flags & TH_URG) { if (flag_count++) printf(","); printf("URG"); }
                printf("]\n");
                
                printf("Window: %u | Checksum: 0x%04X | Header Length: %d bytes\n",
                    ntohs(tcp->th_win), ntohs(tcp->th_sum), tcp->th_off * 4);
                
                int tcp_hdr_len = tcp->th_off * 4;
                const u_char *payload = l4_data + tcp_hdr_len;
                unsigned int payload_len = l4_len - tcp_hdr_len;
                
                if (payload_len > 0) {
                    printf("L7 (Payload): ");
                    const char *app_proto = dst_proto ? dst_proto : (src_proto ? src_proto : "Unknown");
                    if (dst_port == 443 || src_port == 443) {
                        printf("Identified as HTTPS/TLS on port 443");
                    } else if (dst_port == 80 || src_port == 80) {
                        printf("Identified as HTTP on port 80");
                    } else {
                        printf("Identified as %s", app_proto);
                    }
                    printf(" - %u bytes\n", payload_len);
                    printf("Data (first %u bytes):\n", (payload_len > 64) ? 64 : payload_len);
                    print_hex_dump(payload, payload_len);
                }
            }
            else if (ip6_hdr->ip6_nxt == IPPROTO_UDP && l4_len >= sizeof(struct udphdr)) {
                struct udphdr *udp = (struct udphdr *)l4_data;
                uint16_t src_port = ntohs(udp->uh_sport);
                uint16_t dst_port = ntohs(udp->uh_dport);
                
                printf("L4 (UDP): Src Port: %u", src_port);
                const char *src_proto = identify_port(src_port);
                if (src_proto) printf(" (%s)", src_proto);
                
                printf(" | Dst Port: %u", dst_port);
                const char *dst_proto = identify_port(dst_port);
                if (dst_proto) printf(" (%s)", dst_proto);
                
                printf(" | Length: %u | Checksum: 0x%04X\n",
                    ntohs(udp->uh_ulen), ntohs(udp->uh_sum));
                
                const u_char *payload = l4_data + sizeof(struct udphdr);
                unsigned int payload_len = l4_len - sizeof(struct udphdr);
                
                if (payload_len > 0) {
                    printf("L7 (Payload): ");
                    const char *app_proto = dst_proto ? dst_proto : (src_proto ? src_proto : "Unknown");
                    if (dst_port == 53 || src_port == 53) {
                        printf("Identified as DNS on port 53");
                    } else {
                        printf("Identified as %s", app_proto);
                    }
                    printf(" - %u bytes\n", payload_len);
                    printf("Data (first %u bytes):\n", (payload_len > 64) ? 64 : payload_len);
                    print_hex_dump(payload, payload_len);
                }
            }
            
            break;
        }
        case ETHERTYPE_ARP: {
            printf("EtherType: ARP (0x0806)\n");

            if (h->caplen < sizeof(struct ether_header) + sizeof(struct arphdr) + 2*ETH_ALEN + 2*sizeof(struct in_addr)) break;
            
            const u_char *arp_ptr = bytes + sizeof(struct ether_header);
            struct arphdr *arp_hdr = (struct arphdr *)arp_ptr;
            
            const u_char *arp_data = arp_ptr + sizeof(struct arphdr);
            const u_char *sha = arp_data;
            const u_char *spa = arp_data + ETH_ALEN;
            const u_char *tha = spa + 4;
            const u_char *tpa = tha + ETH_ALEN;
            
            char arp_sip[INET_ADDRSTRLEN], arp_tip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, spa, arp_sip, sizeof(arp_sip));
            inet_ntop(AF_INET, tpa, arp_tip, sizeof(arp_tip));
            
            uint16_t operation = ntohs(arp_hdr->ar_op);
            
            printf("L3 (ARP): Operation: %s (%d) | Sender IP: %s | Target IP: %s\n",
                   operation == ARPOP_REQUEST ? "Request" : "Reply",
                   operation,
                   arp_sip, arp_tip);
            
            printf("Sender MAC: %02x:%02x:%02x:%02x:%02x:%02x | "
                   "Target MAC: %02x:%02x:%02x:%02x:%02x:%02x\n"
                   "HW Type: %d | Proto Type: 0x%X | HW Len: %d | Proto Len: %d\n",
                   sha[0], sha[1], sha[2], sha[3], sha[4], sha[5],
                   tha[0], tha[1], tha[2], tha[3], tha[4], tha[5],
                   ntohs(arp_hdr->ar_hrd),
                   ntohs(arp_hdr->ar_pro),
                   arp_hdr->ar_hln,
                   arp_hdr->ar_pln);
            break;
        }
    }

    printf("\n"); 
    fflush(stdout);
}

void sniffing(char *dev_name, char *filter) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;

    // Initialize storage for new session
    init_packet_storage();

    handle = pcap_open_live(dev_name, SNAPLEN, PROMISC, TIMEOUT_MS, errbuf);
    if (!handle) {
        fprintf(stderr, "[C-Shark] pcap_open_live failed for %s: %s\n", dev_name, errbuf);
        return;
    }
    
    if (filter != NULL) {
        struct bpf_program fp;
        bpf_u_int32 net, mask;
        
        if (pcap_lookupnet(dev_name, &net, &mask, errbuf) == -1) {
            fprintf(stderr, "[C-Shark] Warning: couldn't get netmask for device %s\n", dev_name);
            net = 0;
            mask = 0;
        }
        
        if (pcap_compile(handle, &fp, filter, 0, net) == -1) {
            fprintf(stderr, "[C-Shark] Couldn't parse filter %s: %s\n", filter, pcap_geterr(handle));
            pcap_close(handle);
            return;
        }
        
        if (pcap_setfilter(handle, &fp) == -1) {
            fprintf(stderr, "[C-Shark] Couldn't install filter %s: %s\n", filter, pcap_geterr(handle));
            pcap_freecode(&fp);
            pcap_close(handle);
            return;
        }
        
        pcap_freecode(&fp);
        printf("[C-Shark] Filter applied: %s\n", filter);
    }

    g_handle = handle;
    g_packet_id = 0;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigint;
    sigaction(SIGINT, &sa, NULL);

    if (pcap_loop(handle, 0, packet_handler, NULL) < 0) {
        if (g_packet_id == 0) {
            printf("[C-Shark] Capture ended (no packets seen or interrupted).\n");
        } else {
            printf("[C-Shark] Capture ended. Total packets seen: %lu\n", g_packet_id);
        }
    } else {
        printf("[C-Shark] Capture finished. Total packets seen: %lu\n", g_packet_id);
    }

    pcap_close(handle);
    g_handle = NULL;
    g_session_exists = 1;
}

//############## LLM Generated Code Ends ################
