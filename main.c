//############## LLM Generated Code Begins ##############

#include "cshark.h"

// Global variable definitions
pcap_t *g_handle = NULL;
unsigned long g_packet_id = 0;
stored_packet_t *g_stored_packets = NULL;
unsigned long g_stored_count = 0;
int g_session_exists = 0;

int main(){
    printf("[C-Shark] The Command-Line Packet Predator\n\n");
    printf("==============================================\n\n");
    printf("[C-Shark] Searching for available interfaces... ");

    pcap_if_t *alldevs = NULL;
    pcap_if_t *d = NULL;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        printf("Failed!\n");
        return 1;
    }

    if (alldevs == NULL) {
        printf("No interfaces found.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }

    printf("Found!\n\n");

    int i = 1;
    for (d = alldevs; d != NULL; d = d->next, ++i) {
        printf("%2d. %s\n", i, d->name ? d->name : "<unknown>");
    }

    int choice = -1;
    char line[1024];
    while (1) {
        printf("\nSelect an interface to sniff (1-%d):\n", i - 1);
        if (!fgets(line, sizeof(line), stdin)) {
            printf("Input error\n");
            pcap_freealldevs(alldevs);
            return 1;
        }

        line[strcspn(line, "\r\n")] = 0;
        if (strlen(line) == 0 || line[0] == '\0') {
            continue;
        }

        char *endptr = NULL;
        long val = strtol(line, &endptr, 10);
        if (endptr == line || val <= 0 || val > (i - 1)) {
            printf("Enter a number between 1 and %d.\n", i - 1);
            continue;
        }

        choice = (int)val;
        break;
    }

    char *selected_name = NULL;
    int idx = 1;
    for (d = alldevs; d != NULL; d = d->next, idx++) {
        if (idx == choice) {
            selected_name = strdup(d->name ? d->name : "<unknown>");
            break;
        }
    }

    pcap_freealldevs(alldevs);

    if (!selected_name) {
        fprintf(stderr, "[C-Shark] Selected interface not found (internal error).\n");
        return 1;
    }

    while (1) {
        printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", selected_name);
        printf("1. Start Sniffing (All Packets)\n");
        printf("2. Start Sniffing (With Filters)\n");
        printf("3. Inspect Last Session\n");
        printf("4. Exit C-Shark\n");
        printf("\nChoose an option (1-4): ");

        if (!fgets(line, sizeof(line), stdin)) {
            printf("\n[C-Shark] Detected Ctrl+D.\n");
            free(selected_name);
            free_stored_packets();
            return 0;
        }

        line[strcspn(line, "\r\n")] = 0;
        if (strlen(line) == 0) continue;

        char *endptr = NULL;
        long opt = strtol(line, &endptr, 10);
        if (endptr == line || opt < 1 || opt > 4) {
            printf("Enter a number between 1 and 4.\n");
            continue;
        }

        if (opt == 1) {
            sniffing(selected_name, NULL);
        } else if (opt == 2) {
            printf("\n[C-Shark] Select a filter:\n");
            printf("1. HTTP\n");
            printf("2. HTTPS\n");
            printf("3. DNS\n");
            printf("4. ARP\n");
            printf("5. TCP\n");
            printf("6. UDP\n");
            printf("\nChoose a filter (1-6): ");
            
            if (!fgets(line, sizeof(line), stdin)) {
                printf("\n[C-Shark] Input error.\n");
                continue;
            }
            
            line[strcspn(line, "\r\n")] = 0;
            if (strlen(line) == 0) continue;
            
            endptr = NULL;
            long filter_opt = strtol(line, &endptr, 10);
            if (endptr == line || filter_opt < 1 || filter_opt > 6) {
                printf("Enter a number between 1 and 6.\n");
                continue;
            }
            
            char *filter = NULL;
            switch(filter_opt) {
                case 1: filter = "tcp port 80"; break;
                case 2: filter = "tcp port 443"; break;
                case 3: filter = "port 53"; break;
                case 4: filter = "arp"; break;
                case 5: filter = "tcp"; break;
                case 6: filter = "udp"; break;
            }
            
            sniffing(selected_name, filter);
        } else if (opt == 3) {
            inspect_last_session();
        } else if (opt == 4) {
            free(selected_name);
            free_stored_packets();
            return 0;
        } else {
            printf("Option not implemented yet. Choose 1, 2, 3, or 4.\n");
        }
    }

    return 0;
}

//############## LLM Generated Code Ends ################
