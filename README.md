# C-Shark: The Terminal Packet Sniffer

C-Shark is a command-line packet sniffer implemented in **C** using the **libpcap** library.  
It captures, analyzes, and displays network packets with **layer-by-layer protocol decoding (Layers 2–7)**.  
The project demonstrates core **network programming** concepts such as raw packet capture, protocol analysis, and packet filtering.

---

## Features Implemented

### **Phase 1: Interface Discovery & Basic Capture** (5 marks)
Automatic detection and listing of all network interfaces  
User-friendly interface selection menu  
Real-time packet capture with live display  
Graceful interrupt handling (`Ctrl + C` → menu, `Ctrl + D` → exit)

---

### **Phase 2: Layer-by-Layer Packet Dissection** (15 marks)

#### **Layer 2 – Data Link (Ethernet)**
- Source / Destination MAC addresses  
- EtherType identification (IPv4, IPv6, ARP)

#### **Layer 3 – Network**
- **IPv4:** Version, Header Length, ToS, Total Length, ID, Flags, Fragment Offset, TTL, Protocol, Checksum, Source/Destination IPs  
- **IPv6:** Version, Traffic Class, Flow Label, Payload Length, Next Header, Hop Limit, Source/Destination IPs  
- **ARP:** Operation (Request/Reply), Hardware Type, Protocol Type, Sender/Target MAC & IP addresses

#### **Layer 4 – Transport**
- **TCP:** Ports, Sequence/Acknowledgment numbers, Flags (SYN, ACK, FIN, RST, PSH, URG), Window Size, Checksum, Header Length  
- **UDP:** Source/Destination Ports, Length, Checksum

#### **Layer 7 – Application**
- Protocol identification (HTTP, HTTPS, DNS, FTP, SSH, etc.)  
- Payload length display  
- Hex dump (first 64 bytes) with ASCII representation

---

### **Phase 3: Packet Filtering** (2 marks)
HTTP filter (`tcp port 80`)  
HTTPS filter (`tcp port 443`)  
DNS filter (`port 53`)  
ARP filter  
TCP filter (all TCP traffic)  
UDP filter (all UDP traffic)

---

### **Phase 4: Packet Storage** (2 marks)
Stores up to **10 000 packets** per session  
Automatic memory management (clears old session on new capture)  
Error handling for empty sessions

---

### **Phase 5: Detailed Packet Inspection** (6 marks)
Session summary with packet ID, timestamp, and protocol summary  
Detailed inspection showing all header fields with raw and decoded values  
Complete packet hex dump with offset, hex bytes & ASCII representation  
Error handling for invalid packet IDs

---

## Project Structure

```
cshark/
├── cshark.h          # Declarations, structs, constants
├── main.c            # Entry point, interface selection, main menu
├── capture.c         # Packet capture & live decoding
├── utils.c           # Storage, display, inspection
└── Makefile          # Build configuration
```

### **File Descriptions**
- **`cshark.h`** – All includes, macros (`MAX_PACKETS`, `SNAPLEN`), `struct` definitions (`stored_packet_t`), and function declarations  
- **`main.c`** – Interface discovery (`pcap_findalldevs()`), user menu, and main program loop  
- **`capture.c`** – `packet_handler()` callback, `sniffing()` function, and live decoding logic  
- **`utils.c`** – Packet storage (`store/free/init`), hex dump utilities, session inspection, and detailed analysis

---

## Compilation & Execution

### **Requirements**
- GCC compiler  
- libpcap library  
- Root/sudo privileges (for raw socket access)

### **Build**
```bash
make clean
make
```

### **Run**
```bash
sudo ./cshark
```

> **Note:** Root privileges are required because packet sniffing uses raw sockets.

---

## Implementation Details

### **Key Technologies**
- **libpcap** – Packet capture library for low-level network access  
- **BPF (Berkeley Packet Filter)** – Efficient kernel-level filtering  
- **Raw sockets** – Access to Ethernet frames  
- **Standard C networking headers** – Protocol structure definitions

### **Data Structures**
```c
typedef struct {
    struct pcap_pkthdr header;  // Packet metadata (timestamp, lengths)
    u_char *data;               // Raw packet data
} stored_packet_t;
```

---
