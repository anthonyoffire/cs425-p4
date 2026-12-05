# Project 4 - Packet Capture and Analysis

- Name: Anthony Baird
- Email: anthonybaird@u.boisestate.edu
- Class: 525-001

## Known Bugs or Issues

No known issues.

## Experience
This went fairly smoothly. I used Kiro, which likely selected Claude based on the code that it wrote. The first implementation passed all checks, and matched what Wireshark says for all packets that I checked. 

I also tried having Claude use tshark to check these values, but it did fail there. It claimed that some values, such as port, didn't match what the assignment claimed. I opened Wireshark and manually checked each thing that the assignment asked for just to be sure, and Kiro was incorrect. I provided proof to it via screenshots, and it said the source of the failure was an error in the script it wrote.

I know I joked that I might try a small local model this time instead of using good AI, but I only have an 8GB card, so the best I could really run at the moment is Qwen 3.8 35B A3B. After reminding myself how poor it is at following instructions, how many bugs it writes, how bad it is at finding those bugs, and how often it gets stuck in thinking loops, I opted to not do that. A Qwen 4 version did just drop that appears to be much better, but I haven't tested to see how much more usable that one is.

## Design

The code is split into three layers, all declared in `src/lab.h` and implemented in `src/lab.c`. `src/main.c` only reads the file into memory, parses the command line with getopt, and calls the top layer. Every function that reads bytes takes a pointer and a length and never looks past that length, so each one can be tested with a byte array.

1. **Pcap reader** (`pcap_open`, `pcap_next`, `pcap_strerror`). It works on a capture that is already in memory and never touches a file. It reads the magic number to find the byte order, then builds every header value one byte at a time with shifts, with no struct casts and no `ntohs`. It checks every length against the bytes that remain, so a file cut off inside the file header, a record header, or a record's data gives an error status and not a bad read.
2. **Header parsers** (`eth_parse`, `arp_parse`, `ipv4_parse`, `tcp_parse`, `udp_parse`, `inet_checksum`, `transport_checksum`, `format_mac`, `format_ip`, `format_tcp_flags`). Each takes a pointer and a length, fills in a struct, and returns false if the header does not fit or is not legal. There is no I/O and no allocation in this layer.
3. **Decoding and reporting** (`decode_frame`, the flow table, `run_report`). `decode_frame` walks one frame down the stack with the parsers, in the order the assignment lists the checks, and produces its line. The flow table counts packets and original bytes per conversation in both directions. `run_report` runs a whole capture and writes the report to a `FILE *`, so a test can point it at a `tmpfile()` and read the output back.

## Wireshark

### Flows (Statistics → Conversations)

| Conversation | Wireshark (packets / bytes) | My flow summary |
|---|---|---|
| UDP 0.0.0.0:68 ↔ 255.255.255.255:67 | 2 / 684 | 2 / 684 |
| UDP 68.85.2.1:67 ↔ 255.255.255.255:68 | 2 / 684 | 2 / 684 |
| UDP 68.85.2.101:51334 ↔ 68.87.71.226:53 | 2 / 164 | 2 / 164 |
| UDP 68.85.2.101:41337 ↔ 64.233.169.105:33434 | 1 / 82 | 1 / 82 |
| TCP 68.85.2.101:49152 ↔ 64.233.169.105:80 | 13 / 4,403 (shown as "4 kB" in the GUI) | 13 / 4,403 |

The GUI rounds the TCP byte count to "4 kB". I verified the exact 4,403 by exporting it as a CSV, where it gave the full number.

### Checksums

With TCP and UDP checksum validation on, Wireshark flags only **frame 15**: the checksum field holds `0xf96c`, and Wireshark calculates `0xf56c` (Expert Info: Error, group Checksum, status Bad). My parser also reports `cksum=bad` for frame 15 and `cksum=ok` for every other frame.

The checksum field in frame 15 (`0xf96c`) is the same value that frame 18 carries for the same data (seq 2215467234, 1460 bytes). Frame 18 verifies, so the checksum field is intact and the payload of frame 15 is what was damaged. The two calculated values differ by one bit (`0x0400`).

### Raw sequence numbers

| Frame | Flags | Wireshark seq / ack | My parser seq / ack |
|---|---|---|---|
| 10 | SYN | 3127851020 / 0 | 3127851020 / 0 |
| 13 | PSH, ACK (len 77) | 3127851021 / 2215467234 | 3127851021 / 2215467234 |
| 15 | ACK (len 1460) | 2215467234 / 3127851098 | 2215467234 / 3127851098 |
| 16 | PSH, ACK (len 656) | 2215468694 / 3127851098 | 2215468694 / 3127851098 |
| 20 | FIN, ACK | 3127851098 / 2215469350 | 3127851098 / 2215469350 |

### `snaplen.pcap`, frame 15

- Wireshark: 1514 bytes on wire, 96 bytes captured (snap length 96).
- The TCP checksum `0xf96c` is shown as `[unverified]` (Checksum Status: Unverified). The payload is cut off, so the checksum cannot be computed.
- The HTTP layer ends with `[Packet size limited during capture: HTTP truncated]`.
- My parser reports `cksum=partial` for every frame the snaplen cut short: the four DHCP datagrams (frames 1 to 4) and the TCP segments in frames 13, 15, 16 and 18. That is a different state from `bad`: `bad` means the checksum was computed and did not match, and `partial` means it could not be computed. The other frames fit within 96 bytes and keep their `ok` result.
- The TCP conversation still totals 13 packets and 4,403 bytes because the byte count uses the on-wire length, not the captured length.

### Disagreements and bugs found

My parser agreed with Wireshark on every check (thank you Claude!).

### Questions

**Why do the first DHCP messages come from 0.0.0.0 and go to 255.255.255.255?**
When a DHCP client has no address yet, it uses 0.0.0.0 as its source and 255.255.255.255 as its destination (RFC 2131). 

**The ARP request is 42 bytes and the reply is 60. Why?**
The request is frame 6 and the reply is frame 7. Both carry the same 28 byte ARP packet inside a 14 byte Ethernet header, which makes 42 bytes. Ethernet has a 60 bytes minimum, so when it gets to the network card it is padded to 60 bytes. The request was captured before this happened, while the reply is already padded.

**Which frame has a bad checksum, and what did TCP do about it? Name the frames.**
Frame 15 has a bad checksum. The laptop discards it and does not acknowledge it. Frame 16 arrives intact but out of order, so the laptop answers it in frame 17 with a duplicate ACK that still says it's expecting frame 15's sequence number (indicating it was not received). Then the server retransmits in frame 18, this time with a good checksum. The laptop's ACK in frame 19 covers both frame 18 and frame 16.

**What is frame 24, and what made the router send it?**
Frame 24 is an ICMP Time Exceeded message (type 11, code 0, time to live exceeded in transit) from the router to the laptop. The ICMP message holds the start of the dropped datagram, and the one in frame 24 has a TTL of 1, the destination 64.233.169.105, and UDP ports 41337 and 33434, which match frame 23. Frame 23 is a UDP datagram from 68.85.2.101:41337 to 64.233.169.105:33434, sent with an IP TTL of 1, which is how traceroute starts. The router subtracted 1 from the TTL, got 0, dropped the datagram, and reported it. 
