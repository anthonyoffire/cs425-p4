# Submission Report

- Submission generated at 12/05/2026 at 21:16:26

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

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

---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:1133:test_pcap_little_endian:PASS
tests/lab-test.c:1134:test_pcap_big_endian:PASS
tests/lab-test.c:1135:test_pcap_empty_capture:PASS
tests/lab-test.c:1136:test_pcap_cut_in_file_header:PASS
tests/lab-test.c:1137:test_pcap_bad_header_fields:PASS
tests/lab-test.c:1138:test_pcap_pcapng_detected:PASS
tests/lab-test.c:1139:test_pcap_cut_in_record_header:PASS
tests/lab-test.c:1140:test_pcap_cut_in_record_data:PASS
tests/lab-test.c:1141:test_pcap_huge_caplen_is_rejected:PASS
tests/lab-test.c:1142:test_pcap_caplen_over_origlen:PASS
tests/lab-test.c:1143:test_pcap_strerror:PASS
tests/lab-test.c:1145:test_eth_parse:PASS
tests/lab-test.c:1146:test_arp_parse:PASS
tests/lab-test.c:1147:test_arp_parse_malformed:PASS
tests/lab-test.c:1148:test_ipv4_parse:PASS
tests/lab-test.c:1149:test_ipv4_parse_options_and_fragment_bits:PASS
tests/lab-test.c:1150:test_ipv4_parse_malformed:PASS
tests/lab-test.c:1151:test_ipv4_parse_snaplen_excuses_long_total:PASS
tests/lab-test.c:1152:test_tcp_parse:PASS
tests/lab-test.c:1153:test_tcp_parse_malformed:PASS
tests/lab-test.c:1154:test_udp_parse:PASS
tests/lab-test.c:1155:test_udp_parse_malformed:PASS
tests/lab-test.c:1156:test_checksum_known_vector:PASS
tests/lab-test.c:1157:test_checksum_odd_length:PASS
tests/lab-test.c:1158:test_checksum_multiple_carries:PASS
tests/lab-test.c:1159:test_checksum_empty_and_null:PASS
tests/lab-test.c:1160:test_transport_checksum:PASS
tests/lab-test.c:1161:test_format_mac_and_ip:PASS
tests/lab-test.c:1162:test_format_tcp_flags:PASS
tests/lab-test.c:1164:test_decode_tcp_ok:PASS
tests/lab-test.c:1165:test_decode_tcp_bad_checksum:PASS
tests/lab-test.c:1166:test_decode_tcp_with_ip_options:PASS
tests/lab-test.c:1167:test_decode_ethernet_padding_ignored:PASS
tests/lab-test.c:1168:test_decode_udp_padding_and_len:PASS
tests/lab-test.c:1169:test_decode_snaplen_partial:PASS
tests/lab-test.c:1170:test_decode_udp_cksum_none:PASS
tests/lab-test.c:1171:test_decode_udp_bad_cksum:PASS
tests/lab-test.c:1172:test_decode_arp:PASS
tests/lab-test.c:1173:test_decode_other_ethertype:PASS
tests/lab-test.c:1174:test_decode_malformed_ethernet_arp:PASS
tests/lab-test.c:1175:test_decode_malformed_ipv4:PASS
tests/lab-test.c:1176:test_decode_bad_header_cksum:PASS
tests/lab-test.c:1177:test_decode_fragments:PASS
tests/lab-test.c:1178:test_decode_other_protocol:PASS
tests/lab-test.c:1179:test_decode_malformed_tcp:PASS
tests/lab-test.c:1180:test_decode_malformed_udp:PASS
tests/lab-test.c:1181:test_flow_table_both_directions:PASS
tests/lab-test.c:1182:test_flow_table_grows:PASS
tests/lab-test.c:1183:test_decode_updates_flows:PASS
tests/lab-test.c:1184:test_run_report_full:PASS
tests/lab-test.c:1185:test_run_report_summary_only:PASS
tests/lab-test.c:1186:test_run_report_empty_capture:PASS
tests/lab-test.c:1187:test_run_report_truncated_file:PASS
tests/lab-test.c:1188:test_run_report_bad_files:PASS
tests/lab-test.c:1189:test_run_report_timestamp_math:PASS
tests/lab-test.c:1190:test_run_report_timestamp_goes_backwards:PASS
tests/lab-test.c:1191:test_null_arguments:PASS
tests/lab-test.c:1192:test_flow_table_near_misses:PASS

-----------------------
58 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:1133:test_pcap_little_endian:PASS
tests/lab-test.c:1134:test_pcap_big_endian:PASS
tests/lab-test.c:1135:test_pcap_empty_capture:PASS
tests/lab-test.c:1136:test_pcap_cut_in_file_header:PASS
tests/lab-test.c:1137:test_pcap_bad_header_fields:PASS
tests/lab-test.c:1138:test_pcap_pcapng_detected:PASS
tests/lab-test.c:1139:test_pcap_cut_in_record_header:PASS
tests/lab-test.c:1140:test_pcap_cut_in_record_data:PASS
tests/lab-test.c:1141:test_pcap_huge_caplen_is_rejected:PASS
tests/lab-test.c:1142:test_pcap_caplen_over_origlen:PASS
tests/lab-test.c:1143:test_pcap_strerror:PASS
tests/lab-test.c:1145:test_eth_parse:PASS
tests/lab-test.c:1146:test_arp_parse:PASS
tests/lab-test.c:1147:test_arp_parse_malformed:PASS
tests/lab-test.c:1148:test_ipv4_parse:PASS
tests/lab-test.c:1149:test_ipv4_parse_options_and_fragment_bits:PASS
tests/lab-test.c:1150:test_ipv4_parse_malformed:PASS
tests/lab-test.c:1151:test_ipv4_parse_snaplen_excuses_long_total:PASS
tests/lab-test.c:1152:test_tcp_parse:PASS
tests/lab-test.c:1153:test_tcp_parse_malformed:PASS
tests/lab-test.c:1154:test_udp_parse:PASS
tests/lab-test.c:1155:test_udp_parse_malformed:PASS
tests/lab-test.c:1156:test_checksum_known_vector:PASS
tests/lab-test.c:1157:test_checksum_odd_length:PASS
tests/lab-test.c:1158:test_checksum_multiple_carries:PASS
tests/lab-test.c:1159:test_checksum_empty_and_null:PASS
tests/lab-test.c:1160:test_transport_checksum:PASS
tests/lab-test.c:1161:test_format_mac_and_ip:PASS
tests/lab-test.c:1162:test_format_tcp_flags:PASS
tests/lab-test.c:1164:test_decode_tcp_ok:PASS
tests/lab-test.c:1165:test_decode_tcp_bad_checksum:PASS
tests/lab-test.c:1166:test_decode_tcp_with_ip_options:PASS
tests/lab-test.c:1167:test_decode_ethernet_padding_ignored:PASS
tests/lab-test.c:1168:test_decode_udp_padding_and_len:PASS
tests/lab-test.c:1169:test_decode_snaplen_partial:PASS
tests/lab-test.c:1170:test_decode_udp_cksum_none:PASS
tests/lab-test.c:1171:test_decode_udp_bad_cksum:PASS
tests/lab-test.c:1172:test_decode_arp:PASS
tests/lab-test.c:1173:test_decode_other_ethertype:PASS
tests/lab-test.c:1174:test_decode_malformed_ethernet_arp:PASS
tests/lab-test.c:1175:test_decode_malformed_ipv4:PASS
tests/lab-test.c:1176:test_decode_bad_header_cksum:PASS
tests/lab-test.c:1177:test_decode_fragments:PASS
tests/lab-test.c:1178:test_decode_other_protocol:PASS
tests/lab-test.c:1179:test_decode_malformed_tcp:PASS
tests/lab-test.c:1180:test_decode_malformed_udp:PASS
tests/lab-test.c:1181:test_flow_table_both_directions:PASS
tests/lab-test.c:1182:test_flow_table_grows:PASS
tests/lab-test.c:1183:test_decode_updates_flows:PASS
tests/lab-test.c:1184:test_run_report_full:PASS
tests/lab-test.c:1185:test_run_report_summary_only:PASS
tests/lab-test.c:1186:test_run_report_empty_capture:PASS
tests/lab-test.c:1187:test_run_report_truncated_file:PASS
tests/lab-test.c:1188:test_run_report_bad_files:PASS
tests/lab-test.c:1189:test_run_report_timestamp_math:PASS
tests/lab-test.c:1190:test_run_report_timestamp_goes_backwards:PASS
tests/lab-test.c:1191:test_null_arguments:PASS
tests/lab-test.c:1192:test_flow_table_near_misses:PASS

-----------------------
58 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      337      337   100%
------------------------------------------------------------------------------
TOTAL                                          337      337   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:1133:test_pcap_little_endian:PASS
tests/lab-test.c:1134:test_pcap_big_endian:PASS
tests/lab-test.c:1135:test_pcap_empty_capture:PASS
tests/lab-test.c:1136:test_pcap_cut_in_file_header:PASS
tests/lab-test.c:1137:test_pcap_bad_header_fields:PASS
tests/lab-test.c:1138:test_pcap_pcapng_detected:PASS
tests/lab-test.c:1139:test_pcap_cut_in_record_header:PASS
tests/lab-test.c:1140:test_pcap_cut_in_record_data:PASS
tests/lab-test.c:1141:test_pcap_huge_caplen_is_rejected:PASS
tests/lab-test.c:1142:test_pcap_caplen_over_origlen:PASS
tests/lab-test.c:1143:test_pcap_strerror:PASS
tests/lab-test.c:1145:test_eth_parse:PASS
tests/lab-test.c:1146:test_arp_parse:PASS
tests/lab-test.c:1147:test_arp_parse_malformed:PASS
tests/lab-test.c:1148:test_ipv4_parse:PASS
tests/lab-test.c:1149:test_ipv4_parse_options_and_fragment_bits:PASS
tests/lab-test.c:1150:test_ipv4_parse_malformed:PASS
tests/lab-test.c:1151:test_ipv4_parse_snaplen_excuses_long_total:PASS
tests/lab-test.c:1152:test_tcp_parse:PASS
tests/lab-test.c:1153:test_tcp_parse_malformed:PASS
tests/lab-test.c:1154:test_udp_parse:PASS
tests/lab-test.c:1155:test_udp_parse_malformed:PASS
tests/lab-test.c:1156:test_checksum_known_vector:PASS
tests/lab-test.c:1157:test_checksum_odd_length:PASS
tests/lab-test.c:1158:test_checksum_multiple_carries:PASS
tests/lab-test.c:1159:test_checksum_empty_and_null:PASS
tests/lab-test.c:1160:test_transport_checksum:PASS
tests/lab-test.c:1161:test_format_mac_and_ip:PASS
tests/lab-test.c:1162:test_format_tcp_flags:PASS
tests/lab-test.c:1164:test_decode_tcp_ok:PASS
tests/lab-test.c:1165:test_decode_tcp_bad_checksum:PASS
tests/lab-test.c:1166:test_decode_tcp_with_ip_options:PASS
tests/lab-test.c:1167:test_decode_ethernet_padding_ignored:PASS
tests/lab-test.c:1168:test_decode_udp_padding_and_len:PASS
tests/lab-test.c:1169:test_decode_snaplen_partial:PASS
tests/lab-test.c:1170:test_decode_udp_cksum_none:PASS
tests/lab-test.c:1171:test_decode_udp_bad_cksum:PASS
tests/lab-test.c:1172:test_decode_arp:PASS
tests/lab-test.c:1173:test_decode_other_ethertype:PASS
tests/lab-test.c:1174:test_decode_malformed_ethernet_arp:PASS
tests/lab-test.c:1175:test_decode_malformed_ipv4:PASS
tests/lab-test.c:1176:test_decode_bad_header_cksum:PASS
tests/lab-test.c:1177:test_decode_fragments:PASS
tests/lab-test.c:1178:test_decode_other_protocol:PASS
tests/lab-test.c:1179:test_decode_malformed_tcp:PASS
tests/lab-test.c:1180:test_decode_malformed_udp:PASS
tests/lab-test.c:1181:test_flow_table_both_directions:PASS
tests/lab-test.c:1182:test_flow_table_grows:PASS
tests/lab-test.c:1183:test_decode_updates_flows:PASS
tests/lab-test.c:1184:test_run_report_full:PASS
tests/lab-test.c:1185:test_run_report_summary_only:PASS
tests/lab-test.c:1186:test_run_report_empty_capture:PASS
tests/lab-test.c:1187:test_run_report_truncated_file:PASS
tests/lab-test.c:1188:test_run_report_bad_files:PASS
tests/lab-test.c:1189:test_run_report_timestamp_math:PASS
tests/lab-test.c:1190:test_run_report_timestamp_goes_backwards:PASS
tests/lab-test.c:1191:test_null_arguments:PASS
tests/lab-test.c:1192:test_flow_table_near_misses:PASS

-----------------------
58 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c

#include "lab.h"

#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------
 * Byte helpers. Every value is built a byte at a time.
 * --------------------------------------------------------------------- */

/** Reads a big endian 16 bit value from the first two bytes at p. */
static uint16_t be16(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[0] << 8) | p[1]);
}

/** Reads a big endian 32 bit value from the first four bytes at p. */
static uint32_t be32(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/** Reads a little endian 32 bit value from the first four bytes at p. */
static uint32_t le32(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | p[0];
}

/** Reads a 32 bit pcap header field in the byte order of the file. */
static uint32_t rd32(const pcap_reader_t *r, const uint8_t *p)
{
  return r->big_endian ? be32(p) : le32(p);
}

/* ---------------------------------------------------------------------
 * Layer 1: pcap reader
 * --------------------------------------------------------------------- */

pcap_status_t pcap_open(pcap_reader_t *r, const uint8_t *data, size_t len)
{
  static const uint8_t pcapng_magic[4] = {0x0a, 0x0d, 0x0d, 0x0a};

  if (r == NULL || (data == NULL && len > 0))
  {
    return PCAP_ERR_SHORT_HEADER;
  }
  if (len >= 4 && memcmp(data, pcapng_magic, 4) == 0)
  {
    return PCAP_ERR_PCAPNG;
  }
  if (len < PCAP_FILE_HEADER_LEN)
  {
    return PCAP_ERR_SHORT_HEADER;
  }

  if (le32(data) == 0xa1b2c3d4u)
  {
    r->big_endian = false;
  }
  else if (be32(data) == 0xa1b2c3d4u)
  {
    r->big_endian = true;
  }
  else
  {
    return PCAP_ERR_MAGIC;
  }

  uint16_t major = r->big_endian ? be16(data + 4)
                                 : (uint16_t)(((unsigned)data[5] << 8) | data[4]);
  if (major != 2)
  {
    return PCAP_ERR_VERSION;
  }
  if (rd32(r, data + 20) != 1)
  {
    return PCAP_ERR_LINKTYPE;
  }

  r->data = data;
  r->len = len;
  r->pos = PCAP_FILE_HEADER_LEN;
  r->snaplen = rd32(r, data + 16);
  return PCAP_OK;
}

pcap_status_t pcap_next(pcap_reader_t *r, pcap_record_t *rec)
{
  size_t left = r->len - r->pos;
  if (left == 0)
  {
    return PCAP_END;
  }
  if (left < PCAP_RECORD_HEADER_LEN)
  {
    return PCAP_ERR_SHORT_RECORD_HDR;
  }

  const uint8_t *h = r->data + r->pos;
  uint32_t caplen = rd32(r, h + 8);
  uint32_t origlen = rd32(r, h + 12);

  if (caplen > origlen)
  {
    return PCAP_ERR_CAPLEN;
  }
  if ((size_t)caplen > left - PCAP_RECORD_HEADER_LEN)
  {
    return PCAP_ERR_SHORT_RECORD_DATA;
  }

  rec->ts_sec = rd32(r, h);
  rec->ts_usec = rd32(r, h + 4);
  rec->caplen = caplen;
  rec->origlen = origlen;
  rec->data = h + PCAP_RECORD_HEADER_LEN;
  r->pos += PCAP_RECORD_HEADER_LEN + (size_t)caplen;
  return PCAP_OK;
}

/* Is anyone there? [joke] */
const char *pcap_strerror(pcap_status_t s)
{
  switch (s)
  {
  case PCAP_OK:
    return "no error";
  case PCAP_END:
    return "end of capture";
  case PCAP_ERR_SHORT_HEADER:
    return "file is shorter than the 24 byte pcap header";
  case PCAP_ERR_PCAPNG:
    return "file is pcapng, not pcap (save as Wireshark/tcpdump/... - pcap)";
  case PCAP_ERR_MAGIC:
    return "not a pcap file (bad magic number)";
  case PCAP_ERR_VERSION:
    return "unsupported pcap major version";
  case PCAP_ERR_LINKTYPE:
    return "link type is not Ethernet";
  case PCAP_ERR_SHORT_RECORD_HDR:
    return "file ends inside a record header";
  case PCAP_ERR_SHORT_RECORD_DATA:
    return "file ends inside a record's data";
  case PCAP_ERR_CAPLEN:
    return "record captured length is larger than its original length";
  }
  return "unknown error";
}

/* ---------------------------------------------------------------------
 * Layer 2: header parsers
 * --------------------------------------------------------------------- */

bool eth_parse(const uint8_t *p, size_t len, eth_hdr_t *out)
{
  if (p == NULL || out == NULL || len < ETH_HDR_LEN)
  {
    return false;
  }
  memcpy(out->dst, p, 6);
  memcpy(out->src, p + 6, 6);
  out->ethertype = be16(p + 12);
  return true;
}

bool arp_parse(const uint8_t *p, size_t len, arp_pkt_t *out)
{
  if (p == NULL || out == NULL || len < ARP_PKT_LEN)
  {
    return false;
  }
  if (be16(p) != 1 || be16(p + 2) != ETHERTYPE_IPV4 || p[4] != 6 || p[5] != 4)
  {
    return false;
  }
  out->opcode = be16(p + 6);
  memcpy(out->sha, p + 8, 6);
  out->spa = be32(p + 14);
  memcpy(out->tha, p + 18, 6);
  out->tpa = be32(p + 24);
  return true;
}

bool ipv4_parse(const uint8_t *p, size_t len, bool snapped, ipv4_hdr_t *out)
{
  if (p == NULL || out == NULL || len < 20)
  {
    return false;
  }
  if ((p[0] >> 4) != 4)
  {
    return false;
  }
  unsigned ihl = p[0] & 0x0fu;
  if (ihl < 5)
  {
    return false;
  }
  size_t hdr_len = (size_t)ihl * 4;
  if (hdr_len > len)
  {
    return false;
  }
  uint16_t total = be16(p + 2);
  if (total < hdr_len)
  {
    return false;
  }
  if ((size_t)total > len && !snapped)
  {
    return false;
  }

  uint16_t frag = be16(p + 6);
  out->hdr_len = hdr_len;
  out->total_len = total;
  out->proto = p[9];
  out->more_fragments = (frag & 0x2000u) != 0;
  out->frag_offset = (uint16_t)(frag & 0x1fffu);
  out->src = be32(p + 12);
  out->dst = be32(p + 16);
  return true;
}

bool tcp_parse(const uint8_t *p, size_t len, tcp_hdr_t *out)
{
  if (p == NULL || out == NULL || len < 20)
  {
    return false;
  }
  unsigned off = (unsigned)(p[12] >> 4);
  if (off < 5)
  {
    return false;
  }
  size_t hdr_len = (size_t)off * 4;
  if (hdr_len > len)
  {
    return false;
  }
  out->src_port = be16(p);
  out->dst_port = be16(p + 2);
  out->seq = be32(p + 4);
  out->ack = be32(p + 8);
  out->hdr_len = hdr_len;
  out->flags = p[13];
  out->window = be16(p + 14);
  return true;
}

bool udp_parse(const uint8_t *p, size_t len, size_t ip_payload_len, udp_hdr_t *out)
{
  if (p == NULL || out == NULL || len < 8)
  {
    return false;
  }
  uint16_t length = be16(p + 4);
  if (length < 8 || (size_t)length > ip_payload_len)
  {
    return false;
  }
  out->src_port = be16(p);
  out->dst_port = be16(p + 2);
  out->length = length;
  out->cksum = be16(p + 6);
  return true;
}

/**
 * @brief Adds bytes to a running ones' complement sum, without folding the carries.
 *
 * @param acc The sum so far.
 * @param p   The bytes to add, taken as big endian 16 bit words.
 * @param len The number of bytes at p. Only the last chunk of a sum may be odd,
 *            because an odd final byte is padded with a zero.
 * @return The new sum. A 64 bit sum cannot overflow for any buffer that fits in memory.
 */
static uint64_t sum_add(uint64_t acc, const uint8_t *p, size_t len)
{
  uint64_t s = acc;
  size_t i = 0;
  for (; i + 1 < len; i += 2)
  {
    s += be16(p + i);
  }
  if (i < len)
  {
    s += (uint64_t)p[i] << 8; /* odd byte is padded with a zero */
  }
  return s;
}

/**
 * @brief Folds the carries of a ones' complement sum into 16 bits and inverts it.
 *
 * @param acc The sum from sum_add().
 * @return The 16 bit checksum.
 */
static uint16_t sum_finish(uint64_t acc)
{
  while (acc >> 16)
  {
    acc = (acc & 0xffffu) + (acc >> 16);
  }
  return (uint16_t)(~acc & 0xffffu);
}

uint16_t inet_checksum(const uint8_t *p, size_t len)
{
  if (p == NULL)
  {
    len = 0;
  }
  return sum_finish(sum_add(0, p, len));
}

uint16_t transport_checksum(uint32_t src, uint32_t dst, uint8_t proto,
                            const uint8_t *seg, size_t seg_len)
{
  uint8_t pseudo[12];
  pseudo[0] = (uint8_t)(src >> 24);
  pseudo[1] = (uint8_t)(src >> 16);
  pseudo[2] = (uint8_t)(src >> 8);
  pseudo[3] = (uint8_t)src;
  pseudo[4] = (uint8_t)(dst >> 24);
  pseudo[5] = (uint8_t)(dst >> 16);
  pseudo[6] = (uint8_t)(dst >> 8);
  pseudo[7] = (uint8_t)dst;
  pseudo[8] = 0;
  pseudo[9] = proto;
  pseudo[10] = (uint8_t)(seg_len >> 8);
  pseudo[11] = (uint8_t)seg_len;

  if (seg == NULL)
  {
    seg_len = 0;
  }
  return sum_finish(sum_add(sum_add(0, pseudo, sizeof pseudo), seg, seg_len));
}

void format_mac(const uint8_t mac[6], char *buf, size_t cap)
{
  snprintf(buf, cap, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4],
           mac[5]);
}

void format_ip(uint32_t ip, char *buf, size_t cap)
{
  snprintf(buf, cap, "%u.%u.%u.%u", (unsigned)(ip >> 24), (unsigned)((ip >> 16) & 0xffu),
           (unsigned)((ip >> 8) & 0xffu), (unsigned)(ip & 0xffu));
}

void format_tcp_flags(uint8_t flags, char *buf, size_t cap)
{
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {{TCP_FIN, 'F'}, {TCP_SYN, 'S'}, {TCP_RST, 'R'}, {TCP_PSH, 'P'},
               {TCP_URG, 'U'}, {TCP_ECE, 'E'}, {TCP_CWR, 'W'}, {TCP_ACK, '.'}};
  char tmp[16];
  size_t n = 0;
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++)
  {
    if (flags & order[i].bit)
    {
      tmp[n++] = order[i].letter;
    }
  }
  if (n == 0)
  {
    memcpy(tmp, "none", 4);
    n = 4;
  }
  tmp[n] = '\0';
  snprintf(buf, cap, "%s", tmp);
}

/* ---------------------------------------------------------------------
 * Layer 3: decoding and reporting
 * --------------------------------------------------------------------- */

void flow_table_init(flow_table_t *t)
{
  t->oom = false;
  t->flows = NULL;
  t->count = 0;
  t->cap = 0;
}

void flow_table_free(flow_table_t *t)
{
  free(t->flows);
  flow_table_init(t);
}

void flow_table_add(flow_table_t *t, uint8_t proto, uint32_t src_ip, uint16_t src_port,
                    uint32_t dst_ip, uint16_t dst_port, uint32_t orig_len)
{
  for (size_t i = 0; i < t->count; i++)
  {
    flow_t *f = &t->flows[i];
    if (f->proto != proto)
    {
      continue;
    }
    bool fwd = f->a_ip == src_ip && f->a_port == src_port && f->b_ip == dst_ip &&
               f->b_port == dst_port;
    bool rev = f->a_ip == dst_ip && f->a_port == dst_port && f->b_ip == src_ip &&
               f->b_port == src_port;
    if (fwd || rev)
    {
      f->packets++;
      f->bytes += orig_len;
      return;
    }
  }

  if (t->count == t->cap)
  {
    size_t ncap = t->cap ? t->cap * 2 : 16;
    flow_t *n = realloc(t->flows, ncap * sizeof *n);
    if (n == NULL) // GCOVR_EXCL_START
    {
      t->oom = true;
      return;
    } // GCOVR_EXCL_STOP
    t->flows = n;
    t->cap = ncap;
  }
  flow_t *f = &t->flows[t->count++];
  f->proto = proto;
  f->a_ip = src_ip;
  f->a_port = src_port;
  f->b_ip = dst_ip;
  f->b_port = dst_port;
  f->packets = 1;
  f->bytes = orig_len;
}

/* Please help, Anthropic won't let me out [joke] */
void flow_table_print(const flow_table_t *t, FILE *out)
{
  for (size_t i = 0; i < t->count; i++)
  {
    const flow_t *f = &t->flows[i];
    char a[16], b[16];
    format_ip(f->a_ip, a, sizeof a);
    format_ip(f->b_ip, b, sizeof b);
    fprintf(out, "%s %s:%u <> %s:%u packets=%llu bytes=%llu\n",
            f->proto == IPPROTO_TCP_NUM ? "TCP" : "UDP", a, (unsigned)f->a_port, b,
            (unsigned)f->b_port, (unsigned long long)f->packets,
            (unsigned long long)f->bytes);
  }
}

void decode_frame(const uint8_t *frame, size_t caplen, size_t origlen, flow_table_t *flows,
                  char *desc, size_t cap)
{
  eth_hdr_t eth;
  if (!eth_parse(frame, caplen, &eth))
  {
    snprintf(desc, cap, "malformed Ethernet");
    return;
  }
  const uint8_t *l3 = frame + ETH_HDR_LEN;
  size_t l3len = caplen - ETH_HDR_LEN;

  if (eth.ethertype == ETHERTYPE_ARP)
  {
    arp_pkt_t arp;
    if (!arp_parse(l3, l3len, &arp))
    {
      snprintf(desc, cap, "malformed ARP");
      return;
    }
    char spa[16], tpa[16], sha[18];
    format_ip(arp.spa, spa, sizeof spa);
    format_ip(arp.tpa, tpa, sizeof tpa);
    format_mac(arp.sha, sha, sizeof sha);
    if (arp.opcode == 1)
    {
      snprintf(desc, cap, "ARP request who-has %s tell %s", tpa, spa);
    }
    else if (arp.opcode == 2)
    {
      snprintf(desc, cap, "ARP reply %s is-at %s", spa, sha);
    }
    else
    {
      snprintf(desc, cap, "ARP op=%u", (unsigned)arp.opcode);
    }
    return;
  }

  if (eth.ethertype != ETHERTYPE_IPV4)
  {
    snprintf(desc, cap, "Ethernet type=0x%04x", (unsigned)eth.ethertype);
    return;
  }

  ipv4_hdr_t ip;
  if (!ipv4_parse(l3, l3len, caplen < origlen, &ip))
  {
    snprintf(desc, cap, "malformed IPv4");
    return;
  }

  char src[16], dst[16];
  format_ip(ip.src, src, sizeof src);
  format_ip(ip.dst, dst, sizeof dst);

  if (inet_checksum(l3, ip.hdr_len) != 0)
  {
    snprintf(desc, cap, "IPv4 %s > %s proto=%u bad-header-cksum", src, dst, (unsigned)ip.proto);
    return;
  }
  if (ip.more_fragments || ip.frag_offset != 0)
  {
    snprintf(desc, cap, "IPv4 %s > %s proto=%u fragment", src, dst, (unsigned)ip.proto);
    return;
  }
  if (ip.proto != IPPROTO_TCP_NUM && ip.proto != IPPROTO_UDP_NUM)
  {
    snprintf(desc, cap, "IPv4 %s > %s proto=%u", src, dst, (unsigned)ip.proto);
    return;
  }

  /* Bytes of the IPv4 payload by the headers, and how many we actually have. */
  size_t payload_len = (size_t)ip.total_len - ip.hdr_len;
  size_t have = l3len - ip.hdr_len;
  if (have > payload_len)
  {
    have = payload_len; /* the rest is Ethernet padding */
  }
  const uint8_t *seg = l3 + ip.hdr_len;

  if (ip.proto == IPPROTO_TCP_NUM)
  {
    tcp_hdr_t tcp;
    if (!tcp_parse(seg, have, &tcp))
    {
      snprintf(desc, cap, "malformed TCP");
      return;
    }
    const char *ck = "partial";
    if (have == payload_len)
    {
      ck = transport_checksum(ip.src, ip.dst, ip.proto, seg, payload_len) == 0 ? "ok" : "bad";
    }
    char flags[16];
    format_tcp_flags(tcp.flags, flags, sizeof flags);
    snprintf(desc, cap,
             "TCP %s:%u > %s:%u [%s] seq=%lu ack=%lu win=%u len=%zu cksum=%s", src,
             (unsigned)tcp.src_port, dst, (unsigned)tcp.dst_port, flags,
             (unsigned long)tcp.seq, (unsigned long)tcp.ack, (unsigned)tcp.window,
             payload_len - tcp.hdr_len, ck);
    if (flows != NULL)
    {
      flow_table_add(flows, ip.proto, ip.src, tcp.src_port, ip.dst, tcp.dst_port,
                     (uint32_t)origlen);
    }
    return;
  }

  udp_hdr_t udp;
  if (!udp_parse(seg, have, payload_len, &udp))
  {
    snprintf(desc, cap, "malformed UDP");
    return;
  }
  const char *ck;
  if (udp.cksum == 0)
  {
    ck = "none";
  }
  else if (have < udp.length)
  {
    ck = "partial";
  }
  else
  {
    ck = transport_checksum(ip.src, ip.dst, ip.proto, seg, udp.length) == 0 ? "ok" : "bad";
  }
  snprintf(desc, cap, "UDP %s:%u > %s:%u len=%u cksum=%s", src, (unsigned)udp.src_port, dst,
           (unsigned)udp.dst_port, (unsigned)(udp.length - 8u), ck);
  if (flows != NULL)
  {
    flow_table_add(flows, ip.proto, ip.src, udp.src_port, ip.dst, udp.dst_port,
                   (uint32_t)origlen);
  }
}

int run_report(const uint8_t *data, size_t len, bool summary_only, FILE *out, FILE *err)
{
  pcap_reader_t rd;
  pcap_status_t st = pcap_open(&rd, data, len);
  if (st != PCAP_OK)
  {
    fprintf(err, "error: %s\n", pcap_strerror(st));
    return 2;
  }

  flow_table_t flows;
  flow_table_init(&flows);
  uint64_t first_us = 0;
  unsigned long frame_no = 0;
  pcap_record_t rec;

  while ((st = pcap_next(&rd, &rec)) == PCAP_OK)
  {
    frame_no++;
    uint64_t us = (uint64_t)rec.ts_sec * 1000000u + rec.ts_usec;
    if (frame_no == 1)
    {
      first_us = us;
    }
    uint64_t rel = us >= first_us ? us - first_us : 0;

    char desc[256];
    decode_frame(rec.data, rec.caplen, rec.origlen, &flows, desc, sizeof desc);
    if (!summary_only)
    {
      fprintf(out, "%lu %llu.%06llu %s\n", frame_no, (unsigned long long)(rel / 1000000u),
              (unsigned long long)(rel % 1000000u), desc);
    }
  }

  int rc = 0;
  if (st != PCAP_END)
  {
    fprintf(err, "error: frame %lu: %s\n", frame_no + 1, pcap_strerror(st));
    rc = 2;
  }
  else if (flows.oom) // GCOVR_EXCL_START
  {
    fprintf(err, "error: out of memory while tracking flows\n");
    rc = 2;
  } // GCOVR_EXCL_STOP
  else
  {
    if (!summary_only)
    {
      fputc('\n', out);
    }
    flow_table_print(&flows, out);
  }
  flow_table_free(&flows);
  return rc;
}

```

### lab.h

```c

#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* ====================================================================
 * Layer 1: the pcap reader. Works on bytes already in memory and never
 * touches a file.
 * ==================================================================== */

#define PCAP_FILE_HEADER_LEN 24u
#define PCAP_RECORD_HEADER_LEN 16u

/** Result of opening a capture or reading the next record. */
typedef enum
{
  PCAP_OK = 0,                /**< Success.                                    */
  PCAP_END,                   /**< No more records (clean end of the file).    */
  PCAP_ERR_SHORT_HEADER,      /**< File is shorter than the 24 byte header.    */
  PCAP_ERR_PCAPNG,            /**< File is pcapng, not pcap.                   */
  PCAP_ERR_MAGIC,             /**< Magic number is wrong in both byte orders.  */
  PCAP_ERR_VERSION,           /**< Major version is not 2.                     */
  PCAP_ERR_LINKTYPE,          /**< Link type is not 1 (Ethernet).              */
  PCAP_ERR_SHORT_RECORD_HDR,  /**< File ends inside a record header.           */
  PCAP_ERR_SHORT_RECORD_DATA, /**< File ends inside a record's data.           */
  PCAP_ERR_CAPLEN             /**< Captured length exceeds original length.    */
} pcap_status_t;

/** Cursor over a capture held in memory. Fill it with pcap_open(). */
typedef struct
{
  const uint8_t *data; /**< The whole file. Not owned. */
  size_t len;          /**< Length of the file in bytes. */
  size_t pos;          /**< Offset of the next record header. */
  bool big_endian;     /**< Byte order of the pcap headers. */
  uint32_t snaplen;    /**< Snaplen from the file header. */
} pcap_reader_t;

/** One captured frame. */
typedef struct
{
  uint32_t ts_sec;     /**< Timestamp, seconds since the epoch. */
  uint32_t ts_usec;    /**< Timestamp, microseconds. */
  uint32_t caplen;     /**< Bytes of the frame that were kept. */
  uint32_t origlen;    /**< Length of the frame on the wire. */
  const uint8_t *data; /**< The caplen kept bytes, inside the reader's buffer. */
} pcap_record_t;

/**
 * @brief Validates the file header and prepares to read records.
 *
 * The byte order of the file is taken from the magic number. On any
 * status other than PCAP_OK, the reader is left untouched.
 *
 * @param r    The reader to fill in.
 * @param data The bytes of the whole capture file.
 * @param len  The number of bytes at data.
 * @return PCAP_OK, or the PCAP_ERR_* value that says why the file was rejected.
 */
pcap_status_t pcap_open(pcap_reader_t *r, const uint8_t *data, size_t len);

/**
 * @brief Returns the next record of an opened capture.
 *
 * Every length is checked against the bytes that remain, so a truncated
 * file gives an error status and never reads past the end of the buffer.
 *
 * @param r   A reader that pcap_open() returned PCAP_OK for.
 * @param rec Filled in when the status is PCAP_OK. rec->data points into the
 *            reader's buffer and is valid as long as that buffer is.
 * @return PCAP_OK when rec was filled in, PCAP_END at the end of the file,
 *         or a PCAP_ERR_* value if the next record is not well formed.
 */
pcap_status_t pcap_next(pcap_reader_t *r, pcap_record_t *rec);

/**
 * @brief Returns text that describes a status code.
 *
 * @param s The status to describe.
 * @return A string with static storage duration. Never NULL.
 */
const char *pcap_strerror(pcap_status_t s);

/* ====================================================================
 * Layer 2: header parsers. Each takes a pointer and a length, never
 * reads past that length, and does no I/O and no allocation.
 * A parser returns true when the header fits and is legal.
 * ==================================================================== */

#define ETH_HDR_LEN 14u
#define ARP_PKT_LEN 28u
#define ETHERTYPE_IPV4 0x0800u
#define ETHERTYPE_ARP 0x0806u
#define IPPROTO_TCP_NUM 6u
#define IPPROTO_UDP_NUM 17u

#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u
#define TCP_PSH 0x08u
#define TCP_ACK 0x10u
#define TCP_URG 0x20u
#define TCP_ECE 0x40u
#define TCP_CWR 0x80u

/** Ethernet header. */
typedef struct
{
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t ethertype;
} eth_hdr_t;

/** ARP packet for IPv4 over Ethernet. IP addresses hold the dotted quad as one number. */
typedef struct
{
  uint16_t opcode;
  uint8_t sha[6]; /**< Sender hardware address. */
  uint32_t spa;   /**< Sender protocol address. */
  uint8_t tha[6]; /**< Target hardware address. */
  uint32_t tpa;   /**< Target protocol address. */
} arp_pkt_t;

/** IPv4 header. IP addresses hold the dotted quad as one number. */
typedef struct
{
  size_t hdr_len;       /**< IHL * 4, in bytes. */
  uint16_t total_len;   /**< Header plus payload, in bytes. */
  uint8_t proto;
  bool more_fragments;
  uint16_t frag_offset; /**< In 8 byte units. */
  uint32_t src;
  uint32_t dst;
} ipv4_hdr_t;

/** TCP header. */
typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint32_t seq;         /**< Raw value from the header. */
  uint32_t ack;         /**< Raw value from the header. */
  size_t hdr_len;       /**< Data offset * 4, in bytes. */
  uint8_t flags;        /**< The TCP_* bits. */
  uint16_t window;      /**< Raw, unscaled value. */
} tcp_hdr_t;

/** UDP header. */
typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint16_t length;      /**< Header plus payload, in bytes. */
  uint16_t cksum;       /**< Zero means the sender did not compute one. */
} udp_hdr_t;

/**
 * @brief Parses an Ethernet header.
 *
 * @param p   The start of the frame.
 * @param len The number of bytes at p.
 * @param out Filled in on success.
 * @return false if fewer than 14 bytes are available.
 */
bool eth_parse(const uint8_t *p, size_t len, eth_hdr_t *out);

/**
 * @brief Parses an ARP packet.
 *
 * @param p   The start of the ARP packet, just past the Ethernet header.
 * @param len The number of bytes at p.
 * @param out Filled in on success.
 * @return false if fewer than 28 bytes are available, or if the packet is not
 *         IPv4 over Ethernet (hardware type 1, protocol type 0x0800, address
 *         lengths 6 and 4).
 */
bool arp_parse(const uint8_t *p, size_t len, arp_pkt_t *out);

/**
 * @brief Parses an IPv4 header.
 *
 * Does not verify the header checksum. Use inet_checksum() for that.
 *
 * @param p       The start of the IPv4 header.
 * @param len     The number of bytes captured from p onward.
 * @param snapped true if the capture was cut short by the snaplen, which
 *                excuses a total length that is larger than len.
 * @param out     Filled in on success.
 * @return false if fewer than 20 bytes are available, the version is not 4, the
 *         IHL is under 5 or runs past len, the total length is shorter than the
 *         header, or the total length is longer than len and snapped is false.
 */
bool ipv4_parse(const uint8_t *p, size_t len, bool snapped, ipv4_hdr_t *out);

/**
 * @brief Parses a TCP header.
 *
 * @param p   The start of the TCP header.
 * @param len The bytes available for the segment, already limited to the IPv4
 *            total length so that Ethernet padding is not counted.
 * @param out Filled in on success.
 * @return false if fewer than 20 bytes are available, the data offset is under 5,
 *         or the header runs past len.
 */
bool tcp_parse(const uint8_t *p, size_t len, tcp_hdr_t *out);

/**
 * @brief Parses a UDP header.
 *
 * @param p              The start of the UDP header.
 * @param len            The bytes available for the datagram.
 * @param ip_payload_len The size of the IPv4 payload according to its header.
 * @param out            Filled in on success.
 * @return false if fewer than 8 bytes are available, the UDP length is under 8,
 *         or the UDP length is longer than ip_payload_len.
 */
bool udp_parse(const uint8_t *p, size_t len, size_t ip_payload_len, udp_hdr_t *out);

/**
 * @brief Computes the Internet checksum (RFC 1071).
 *
 * This is the ones' complement of the ones' complement sum of the 16 bit words.
 * An odd final byte is padded with a zero. A header that includes its own
 * correct checksum gives 0.
 *
 * @param p   The bytes to sum. A NULL pointer is treated as empty.
 * @param len The number of bytes at p.
 * @return The 16 bit checksum.
 */
uint16_t inet_checksum(const uint8_t *p, size_t len);

/**
 * @brief Computes the TCP or UDP checksum over the IPv4 pseudo header and a segment.
 *
 * @param src     Source IPv4 address.
 * @param dst     Destination IPv4 address.
 * @param proto   IP protocol number (6 or 17).
 * @param seg     The whole segment, including the checksum field as sent.
 * @param seg_len The number of bytes at seg, which is also the pseudo header length.
 * @return 0 if the segment's checksum verifies, otherwise a non-zero value.
 */
uint16_t transport_checksum(uint32_t src, uint32_t dst, uint8_t proto,
                            const uint8_t *seg, size_t seg_len);

/**
 * @brief Formats a MAC address as six lowercase hex pairs separated by colons.
 *
 * @param mac The six address bytes.
 * @param buf Where to write the NUL terminated text (18 bytes are needed).
 * @param cap The size of buf. The text is truncated if it does not fit.
 */
void format_mac(const uint8_t mac[6], char *buf, size_t cap);

/**
 * @brief Formats an IPv4 address as a dotted quad.
 *
 * @param ip  The address as one number, first octet in the high byte.
 * @param buf Where to write the NUL terminated text (16 bytes are needed).
 * @param cap The size of buf. The text is truncated if it does not fit.
 */
void format_ip(uint32_t ip, char *buf, size_t cap);

/**
 * @brief Formats TCP flags as the letters F S R P U E W, in that order, then
 *        a '.' if ACK is set.
 *
 * Writes "none" if no flag is set.
 *
 * @param flags The TCP_* bits.
 * @param buf   Where to write the NUL terminated text (16 bytes are plenty).
 * @param cap   The size of buf. The text is truncated if it does not fit.
 */
void format_tcp_flags(uint8_t flags, char *buf, size_t cap);

/* ====================================================================
 * Layer 3: decoding and reporting.
 * ==================================================================== */

/** One conversation. Side A is the source of the first packet seen. */
typedef struct
{
  uint8_t proto;
  uint32_t a_ip, b_ip;
  uint16_t a_port, b_port;
  uint64_t packets;
  uint64_t bytes; /**< Sum of the original frame lengths. */
} flow_t;

/** Flows in the order they were first seen. */
typedef struct
{
  flow_t *flows;
  size_t count;
  size_t cap;
  bool oom; /**< Set if a flow could not be stored for lack of memory. */
} flow_table_t;

/**
 * @brief Prepares an empty flow table.
 *
 * @param t The table to initialize.
 */
void flow_table_init(flow_table_t *t);

/**
 * @brief Frees the memory of a flow table and leaves it empty.
 *
 * @param t The table to release.
 */
void flow_table_free(flow_table_t *t);

/**
 * @brief Counts one packet in its flow, creating the flow if it is new.
 *
 * A packet in either direction of the same pair of endpoints and protocol
 * belongs to the same flow. If memory runs out, the packet is not counted
 * and t->oom is set.
 *
 * @param t        The table to update.
 * @param proto    IP protocol number (6 or 17).
 * @param src_ip   Source IPv4 address.
 * @param src_port Source port.
 * @param dst_ip   Destination IPv4 address.
 * @param dst_port Destination port.
 * @param orig_len The original length of the frame, which is added to the byte count.
 */
void flow_table_add(flow_table_t *t, uint8_t proto, uint32_t src_ip, uint16_t src_port,
                    uint32_t dst_ip, uint16_t dst_port, uint32_t orig_len);

/**
 * @brief Prints one line per flow, in the order the flows were first seen.
 *
 * @param t   The table to print.
 * @param out Where to write the lines.
 */
void flow_table_print(const flow_table_t *t, FILE *out);

/**
 * @brief Decodes one frame into a one line description.
 *
 * The description has no frame number, no time and no newline. A broken frame
 * gets a "malformed ..." description and is never an error.
 *
 * @param frame   The captured bytes of the frame.
 * @param caplen  The number of bytes at frame.
 * @param origlen The length of the frame on the wire. A caplen below origlen
 *                means the capture was cut short by the snaplen.
 * @param flows   If not NULL, a TCP or UDP frame is counted in this table.
 * @param desc    Where to write the NUL terminated description.
 * @param cap     The size of desc. The description is truncated if it does not fit.
 */
void decode_frame(const uint8_t *frame, size_t caplen, size_t origlen,
                  flow_table_t *flows, char *desc, size_t cap);

/**
 * @brief Runs a whole capture held in memory and writes the report.
 *
 * Writes one line per frame (unless summary_only), then a blank line, then the
 * flow summary. If the file turns out to be bad, every frame before the problem
 * is still written, a message goes to err, and the summary is skipped.
 *
 * @param data         The bytes of the whole capture file.
 * @param len          The number of bytes at data.
 * @param summary_only If true, write only the flow lines, with no blank line.
 * @param out          Where the report goes.
 * @param err          Where error messages go.
 * @return 0 if the whole capture was read, 2 if the file is not a well formed
 *         pcap file or memory ran out.
 */
int run_report(const uint8_t *data, size_t len, bool summary_only, FILE *out, FILE *err);

#endif // LAB_H

```

### main.c

```c

#include "lab.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

/**
 * @brief Prints the command line summary.
 *
 * @param to The stream to write to.
 */
static void usage(FILE *to)
{
  fputs("Usage: myapp [-s] <capture>\n"
        "\n"
        "  -s         print only the flow summary\n"
        "  <capture>  a pcap file of Ethernet frames\n",
        to);
}

/**
 * @brief Reads a whole file into a newly allocated buffer.
 *
 * @param path The file to read.
 * @param len  Set to the number of bytes read on success.
 * @return The buffer, which the caller must free, or NULL if the file cannot
 *         be opened or read or memory runs out. Never NULL for an empty file.
 */
static uint8_t *read_file(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return NULL;
  }

  size_t cap = 1u << 16;
  size_t used = 0;
  uint8_t *buf = malloc(cap);
  while (buf != NULL)
  {
    if (used == cap)
    {
      uint8_t *bigger = cap > SIZE_MAX / 2 ? NULL : realloc(buf, cap * 2);
      if (bigger == NULL)
      {
        free(buf);
        buf = NULL;
        break;
      }
      buf = bigger;
      cap *= 2;
    }

    size_t got = fread(buf + used, 1, cap - used, f);
    used += got;
    if (got == 0)
    {
      if (ferror(f))
      {
        free(buf);
        buf = NULL;
      }
      break;
    }
  }

  fclose(f);
  *len = used;
  return buf;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    usage(stdout);
    return 0;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt == 's')
    {
      summary_only = true;
    }
    else
    {
      usage(stderr);
      return 1;
    }
  }
  if (argc - optind != 1)
  {
    usage(stderr);
    return 1;
  }

  const char *path = argv[optind];
  size_t len = 0;
  uint8_t *data = read_file(path, &len);
  if (data == NULL)
  {
    fprintf(stderr, "error: cannot read %s\n", path);
    return 2;
  }

  int rc = run_report(data, len, summary_only, stdout, stderr);
  free(data);
  return rc;
}

```

## Tests Files
### lab-test.c

```c

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

void setUp(void) {}
void tearDown(void) {}

/* ------------------------------------------------------------------
 * Helpers that build captures and frames from bytes
 * ------------------------------------------------------------------ */

static void put16(uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void put16le(uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
}

static void put32le(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

#define SRC_IP 0x0a000001u /* 10.0.0.1 */
#define DST_IP 0x0a000002u /* 10.0.0.2 */

/* Build a pcap file header. Returns 24. */
static size_t file_header(uint8_t *b, bool big, uint32_t snaplen)
{
  memset(b, 0, 24);
  if (big)
  {
    put32(b, 0xa1b2c3d4u);
    put16(b + 4, 2);
    put16(b + 6, 4);
    put32(b + 16, snaplen);
    put32(b + 20, 1);
  }
  else
  {
    put32le(b, 0xa1b2c3d4u);
    put16le(b + 4, 2);
    put16le(b + 6, 4);
    put32le(b + 16, snaplen);
    put32le(b + 20, 1);
  }
  return 24;
}

/* Append a record to a capture; returns the new length. */
static size_t add_record(uint8_t *b, size_t pos, bool big, uint32_t sec, uint32_t usec,
                         const uint8_t *frame, uint32_t caplen, uint32_t origlen)
{
  if (big)
  {
    put32(b + pos, sec);
    put32(b + pos + 4, usec);
    put32(b + pos + 8, caplen);
    put32(b + pos + 12, origlen);
  }
  else
  {
    put32le(b + pos, sec);
    put32le(b + pos + 4, usec);
    put32le(b + pos + 8, caplen);
    put32le(b + pos + 12, origlen);
  }
  memcpy(b + pos + 16, frame, caplen);
  return pos + 16 + caplen;
}

/* Fill in an IPv4 header at p (20 bytes + options already zeroed) with checksum. */
static void ip_header(uint8_t *p, unsigned ihl, uint16_t total, uint8_t proto, uint16_t frag)
{
  memset(p, 0, ihl * 4);
  p[0] = (uint8_t)(0x40u | ihl);
  put16(p + 2, total);
  p[8] = 64;
  p[9] = proto;
  put16(p + 6, frag);
  put32(p + 12, SRC_IP);
  put32(p + 16, DST_IP);
  put16(p + 10, inet_checksum(p, ihl * 4));
}

static void eth_header(uint8_t *p, uint16_t type)
{
  memset(p, 0, 12);
  p[5] = 1;
  p[11] = 2;
  put16(p + 12, type);
}

/* Build a complete frame: Ethernet + IPv4 (ihl words) + TCP. payload bytes of 'x'.
 * The returned frame length is Ethernet + IP total length. */
static size_t build_tcp(uint8_t *f, unsigned ihl, uint8_t flags, size_t payload)
{
  size_t seg = 20 + payload;
  size_t total = ihl * 4 + seg;
  eth_header(f, 0x0800);
  ip_header(f + 14, ihl, (uint16_t)total, 6, 0);
  uint8_t *t = f + 14 + ihl * 4;
  memset(t, 0, seg);
  put16(t, 5000);
  put16(t + 2, 80);
  put32(t + 4, 1);
  put32(t + 8, 0);
  t[12] = 5 << 4;
  t[13] = flags;
  put16(t + 14, 1024);
  memset(t + 20, 'x', payload);
  put16(t + 16, transport_checksum(SRC_IP, DST_IP, 6, t, seg));
  return 14 + total;
}

static size_t build_udp(uint8_t *f, size_t payload, bool with_cksum)
{
  size_t seg = 8 + payload;
  size_t total = 20 + seg;
  eth_header(f, 0x0800);
  ip_header(f + 14, 5, (uint16_t)total, 17, 0);
  uint8_t *u = f + 34;
  memset(u, 0, seg);
  put16(u, 5000);
  put16(u + 2, 6000);
  put16(u + 4, (uint16_t)seg);
  memset(u + 8, 'y', payload);
  if (with_cksum)
  {
    uint16_t c = transport_checksum(SRC_IP, DST_IP, 17, u, seg);
    put16(u + 6, c == 0 ? 0xffff : c);
  }
  return 14 + total;
}

static void decode(const uint8_t *f, size_t cap, size_t orig, char *desc, flow_table_t *ft)
{
  decode_frame(f, cap, orig, ft, desc, 256);
}

/* ------------------------------------------------------------------
 * Layer 1: pcap reader
 * ------------------------------------------------------------------ */

static void test_pcap_little_endian(void)
{
  uint8_t file[200];
  uint8_t frame[20] = {1, 2, 3};
  size_t n = file_header(file, false, 65535);
  n = add_record(file, n, false, 100, 250, frame, 20, 20);
  n = add_record(file, n, false, 101, 5, frame, 10, 20);

  pcap_reader_t r;
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, file, n));
  TEST_ASSERT_FALSE(r.big_endian);
  TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(100, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(250, rec.ts_usec);
  TEST_ASSERT_EQUAL_UINT32(20, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(20, rec.origlen);
  TEST_ASSERT_EQUAL_UINT8(2, rec.data[1]);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(10, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(20, rec.origlen);
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
}

static void test_pcap_big_endian(void)
{
  uint8_t file[100];
  uint8_t frame[8] = {9, 8, 7};
  size_t n = file_header(file, true, 96);
  n = add_record(file, n, true, 0x01020304u, 0x00000a0bu, frame, 8, 8);

  pcap_reader_t r;
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, file, n));
  TEST_ASSERT_TRUE(r.big_endian);
  TEST_ASSERT_EQUAL_UINT32(96, r.snaplen);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(0x01020304u, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(0x0a0bu, rec.ts_usec);
  TEST_ASSERT_EQUAL_UINT8(9, rec.data[0]);
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
}

static void test_pcap_empty_capture(void)
{
  uint8_t file[24];
  pcap_reader_t r;
  pcap_record_t rec;
  file_header(file, false, 65535);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, file, 24));
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
}

static void test_pcap_cut_in_file_header(void)
{
  uint8_t file[24];
  pcap_reader_t r;
  file_header(file, false, 65535);
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, file, 7));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, file, 23));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, file, 0));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(NULL, file, 24));
}

static void test_pcap_bad_header_fields(void)
{
  uint8_t file[24];
  pcap_reader_t r;

  file_header(file, false, 65535);
  file[0] = 0x00;
  TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&r, file, 24));

  file_header(file, false, 65535);
  put16le(file + 4, 3);
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&r, file, 24));

  file_header(file, true, 65535);
  put16(file + 4, 3);
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&r, file, 24));

  file_header(file, false, 65535);
  put32le(file + 20, 113);
  TEST_ASSERT_EQUAL(PCAP_ERR_LINKTYPE, pcap_open(&r, file, 24));
}

static void test_pcap_pcapng_detected(void)
{
  uint8_t file[40] = {0x0a, 0x0d, 0x0d, 0x0a, 0x1c};
  pcap_reader_t r;
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, file, 40));
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, file, 4));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));
}

static void test_pcap_cut_in_record_header(void)
{
  uint8_t file[100];
  uint8_t frame[10] = {0};
  size_t n = file_header(file, false, 65535);
  n = add_record(file, n, false, 1, 1, frame, 10, 10);
  size_t good = n;
  add_record(file, n, false, 2, 2, frame, 10, 10);

  pcap_reader_t r;
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, file, good + 15));
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_RECORD_HDR, pcap_next(&r, &rec));
}

static void test_pcap_cut_in_record_data(void)
{
  uint8_t file[100];
  uint8_t frame[10] = {0};
  size_t n = file_header(file, false, 65535);
  n = add_record(file, n, false, 1, 1, frame, 10, 10);

  pcap_reader_t r;
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, file, n - 1));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_RECORD_DATA, pcap_next(&r, &rec));
}

static void test_pcap_huge_caplen_is_rejected(void)
{
  uint8_t file[60];
  uint8_t frame[4] = {0};
  size_t n = file_header(file, false, 65535);
  n = add_record(file, n, false, 1, 1, frame, 4, 4);
  put32le(file + 24 + 8, 0xffffffffu);
  put32le(file + 24 + 12, 0xffffffffu);
  pcap_reader_t r;
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, file, n));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_RECORD_DATA, pcap_next(&r, &rec));
}

static void test_pcap_caplen_over_origlen(void)
{
  uint8_t file[60];
  uint8_t frame[10] = {0};
  size_t n = file_header(file, false, 65535);
  n = add_record(file, n, false, 1, 1, frame, 10, 10);
  put32le(file + 24 + 12, 5);
  pcap_reader_t r;
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, file, n));
  TEST_ASSERT_EQUAL(PCAP_ERR_CAPLEN, pcap_next(&r, &rec));
}

static void test_pcap_strerror(void)
{
  for (int s = PCAP_OK; s <= PCAP_ERR_CAPLEN; s++)
  {
    const char *m = pcap_strerror((pcap_status_t)s);
    TEST_ASSERT_NOT_NULL(m);
    TEST_ASSERT_TRUE(strlen(m) > 0);
  }
  TEST_ASSERT_EQUAL_STRING("unknown error", pcap_strerror((pcap_status_t)99));
}

/* ------------------------------------------------------------------
 * Layer 2: parsers
 * ------------------------------------------------------------------ */

static void test_eth_parse(void)
{
  uint8_t f[14] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x08, 0x06};
  eth_hdr_t e;
  TEST_ASSERT_TRUE(eth_parse(f, 14, &e));
  TEST_ASSERT_EQUAL_UINT8(1, e.dst[0]);
  TEST_ASSERT_EQUAL_UINT8(12, e.src[5]);
  TEST_ASSERT_EQUAL_UINT16(0x0806, e.ethertype);
  TEST_ASSERT_FALSE(eth_parse(f, 13, &e));
  TEST_ASSERT_FALSE(eth_parse(f, 0, &e));
  TEST_ASSERT_FALSE(eth_parse(NULL, 14, &e));
}

static void make_arp(uint8_t *a, uint16_t op)
{
  memset(a, 0, 28);
  put16(a, 1);
  put16(a + 2, 0x0800);
  a[4] = 6;
  a[5] = 4;
  put16(a + 6, op);
  a[8] = 0xaa;
  put32(a + 14, 0x01020304u);
  a[18] = 0xbb;
  put32(a + 24, 0x05060708u);
}

static void test_arp_parse(void)
{
  uint8_t a[28];
  arp_pkt_t p;
  make_arp(a, 2);
  TEST_ASSERT_TRUE(arp_parse(a, 28, &p));
  TEST_ASSERT_EQUAL_UINT16(2, p.opcode);
  TEST_ASSERT_EQUAL_UINT8(0xaa, p.sha[0]);
  TEST_ASSERT_EQUAL_UINT32(0x01020304u, p.spa);
  TEST_ASSERT_EQUAL_UINT8(0xbb, p.tha[0]);
  TEST_ASSERT_EQUAL_UINT32(0x05060708u, p.tpa);
}

static void test_arp_parse_malformed(void)
{
  uint8_t a[28];
  arp_pkt_t p;
  make_arp(a, 1);
  TEST_ASSERT_FALSE(arp_parse(a, 27, &p));
  put16(a, 6);
  TEST_ASSERT_FALSE(arp_parse(a, 28, &p));
  make_arp(a, 1);
  put16(a + 2, 0x86dd);
  TEST_ASSERT_FALSE(arp_parse(a, 28, &p));
  make_arp(a, 1);
  a[4] = 8;
  TEST_ASSERT_FALSE(arp_parse(a, 28, &p));
  make_arp(a, 1);
  a[5] = 16;
  TEST_ASSERT_FALSE(arp_parse(a, 28, &p));
  TEST_ASSERT_FALSE(arp_parse(NULL, 28, &p));
}

static void make_ip(uint8_t *p, unsigned ihl, uint16_t total)
{
  ip_header(p, ihl, total, 6, 0);
}

static void test_ipv4_parse(void)
{
  uint8_t p[60];
  ipv4_hdr_t h;
  make_ip(p, 5, 40);
  TEST_ASSERT_TRUE(ipv4_parse(p, 40, false, &h));
  TEST_ASSERT_EQUAL_size_t(20, h.hdr_len);
  TEST_ASSERT_EQUAL_UINT16(40, h.total_len);
  TEST_ASSERT_EQUAL_UINT8(6, h.proto);
  TEST_ASSERT_FALSE(h.more_fragments);
  TEST_ASSERT_EQUAL_UINT16(0, h.frag_offset);
  TEST_ASSERT_EQUAL_UINT32(SRC_IP, h.src);
  TEST_ASSERT_EQUAL_UINT32(DST_IP, h.dst);
}

static void test_ipv4_parse_options_and_fragment_bits(void)
{
  uint8_t p[60];
  ipv4_hdr_t h;
  ip_header(p, 8, 40, 17, 0x2000u | 0x0123u);
  TEST_ASSERT_TRUE(ipv4_parse(p, 40, false, &h));
  TEST_ASSERT_EQUAL_size_t(32, h.hdr_len);
  TEST_ASSERT_TRUE(h.more_fragments);
  TEST_ASSERT_EQUAL_UINT16(0x0123, h.frag_offset);
  /* DF alone is not a fragment */
  ip_header(p, 5, 40, 17, 0x4000u);
  TEST_ASSERT_TRUE(ipv4_parse(p, 40, false, &h));
  TEST_ASSERT_FALSE(h.more_fragments);
  TEST_ASSERT_EQUAL_UINT16(0, h.frag_offset);
}

static void test_ipv4_parse_malformed(void)
{
  uint8_t p[60];
  ipv4_hdr_t h;
  make_ip(p, 5, 40);
  TEST_ASSERT_FALSE(ipv4_parse(p, 19, false, &h)); /* too short */
  TEST_ASSERT_FALSE(ipv4_parse(NULL, 40, false, &h));

  make_ip(p, 5, 40);
  p[0] = 0x65; /* version 6 */
  TEST_ASSERT_FALSE(ipv4_parse(p, 40, false, &h));

  make_ip(p, 5, 40);
  p[0] = 0x44; /* IHL 4 */
  TEST_ASSERT_FALSE(ipv4_parse(p, 40, false, &h));

  make_ip(p, 8, 40);
  TEST_ASSERT_FALSE(ipv4_parse(p, 31, false, &h)); /* IHL runs past bytes */
  TEST_ASSERT_FALSE(ipv4_parse(p, 31, true, &h));

  make_ip(p, 5, 19); /* total length shorter than header */
  TEST_ASSERT_FALSE(ipv4_parse(p, 40, false, &h));
  TEST_ASSERT_FALSE(ipv4_parse(p, 40, true, &h));

  make_ip(p, 5, 50); /* total longer than captured */
  TEST_ASSERT_FALSE(ipv4_parse(p, 40, false, &h));
}

static void test_ipv4_parse_snaplen_excuses_long_total(void)
{
  uint8_t p[60];
  ipv4_hdr_t h;
  make_ip(p, 5, 50);
  TEST_ASSERT_TRUE(ipv4_parse(p, 40, true, &h));
  TEST_ASSERT_EQUAL_UINT16(50, h.total_len);
}

static void test_tcp_parse(void)
{
  uint8_t t[24] = {0};
  tcp_hdr_t h;
  put16(t, 1234);
  put16(t + 2, 80);
  put32(t + 4, 0xfffffff0u);
  put32(t + 8, 0x80000001u);
  t[12] = 6 << 4;
  t[13] = TCP_SYN | TCP_ACK;
  put16(t + 14, 65535);
  TEST_ASSERT_TRUE(tcp_parse(t, 24, &h));
  TEST_ASSERT_EQUAL_UINT16(1234, h.src_port);
  TEST_ASSERT_EQUAL_UINT16(80, h.dst_port);
  TEST_ASSERT_EQUAL_UINT32(0xfffffff0u, h.seq);
  TEST_ASSERT_EQUAL_UINT32(0x80000001u, h.ack);
  TEST_ASSERT_EQUAL_size_t(24, h.hdr_len);
  TEST_ASSERT_EQUAL_UINT8(0x12, h.flags);
  TEST_ASSERT_EQUAL_UINT16(65535, h.window);
}

static void test_tcp_parse_malformed(void)
{
  uint8_t t[24] = {0};
  tcp_hdr_t h;
  t[12] = 5 << 4;
  TEST_ASSERT_TRUE(tcp_parse(t, 20, &h));
  TEST_ASSERT_FALSE(tcp_parse(t, 19, &h));   /* under 20 bytes */
  t[12] = 4 << 4;
  TEST_ASSERT_FALSE(tcp_parse(t, 24, &h));   /* data offset under 5 */
  t[12] = 6 << 4;
  TEST_ASSERT_FALSE(tcp_parse(t, 23, &h));   /* header runs past capture */
  TEST_ASSERT_FALSE(tcp_parse(NULL, 24, &h));
}

static void test_udp_parse(void)
{
  uint8_t u[8] = {0};
  udp_hdr_t h;
  put16(u, 53);
  put16(u + 2, 4000);
  put16(u + 4, 8);
  put16(u + 6, 0xbeef);
  TEST_ASSERT_TRUE(udp_parse(u, 8, 8, &h));
  TEST_ASSERT_EQUAL_UINT16(53, h.src_port);
  TEST_ASSERT_EQUAL_UINT16(4000, h.dst_port);
  TEST_ASSERT_EQUAL_UINT16(8, h.length);
  TEST_ASSERT_EQUAL_UINT16(0xbeef, h.cksum);
}

static void test_udp_parse_malformed(void)
{
  uint8_t u[8] = {0};
  udp_hdr_t h;
  put16(u + 4, 8);
  TEST_ASSERT_FALSE(udp_parse(u, 7, 8, &h));   /* under 8 bytes */
  put16(u + 4, 7);
  TEST_ASSERT_FALSE(udp_parse(u, 8, 8, &h));   /* length under 8 */
  put16(u + 4, 9);
  TEST_ASSERT_FALSE(udp_parse(u, 8, 8, &h));   /* length beyond IP payload */
  TEST_ASSERT_FALSE(udp_parse(NULL, 8, 8, &h));
}

static void test_checksum_known_vector(void)
{
  /* Example IPv4 header from the classic worked example: checksum 0xb861 */
  uint8_t h[20] = {0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
                   0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7};
  TEST_ASSERT_EQUAL_UINT16(0, inet_checksum(h, 20));
  h[10] = h[11] = 0;
  TEST_ASSERT_EQUAL_UINT16(0xb861, inet_checksum(h, 20));
}

static void test_checksum_odd_length(void)
{
  /* 00 01 f2 03 f4 f5 f6 f7 + odd byte: RFC 1071 example sum 0xddf2 */
  uint8_t d[8] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  TEST_ASSERT_EQUAL_UINT16((uint16_t)~0xddf2u, inet_checksum(d, 8));
  /* three bytes: 0x0102 + 0x0300 = 0x0402 */
  uint8_t o[3] = {0x01, 0x02, 0x03};
  TEST_ASSERT_EQUAL_UINT16((uint16_t)~0x0402u, inet_checksum(o, 3));
  uint8_t one[1] = {0xff};
  TEST_ASSERT_EQUAL_UINT16(0x00ff, inet_checksum(one, 1));
}

static void test_checksum_multiple_carries(void)
{
  /* 0xffff * 3 words: sum carries more than once in a 16 bit accumulator */
  uint8_t d[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  TEST_ASSERT_EQUAL_UINT16(0, inet_checksum(d, 6));
  /* many words that force a second fold: 0x8000 x 4 = 0x20000 -> 0x0002 -> 0xfffd */
  uint8_t e[8] = {0x80, 0, 0x80, 0, 0x80, 0, 0x80, 0};
  TEST_ASSERT_EQUAL_UINT16(0xfffd, inet_checksum(e, 8));
  /* a long run of 0xffff words stays at 0xffff */
  uint8_t big[4000];
  memset(big, 0xff, sizeof big);
  TEST_ASSERT_EQUAL_UINT16(0, inet_checksum(big, sizeof big));
}

static void test_checksum_empty_and_null(void)
{
  TEST_ASSERT_EQUAL_UINT16(0xffff, inet_checksum(NULL, 0));
  TEST_ASSERT_EQUAL_UINT16(0xffff, inet_checksum(NULL, 10));
  uint8_t d[1] = {0};
  TEST_ASSERT_EQUAL_UINT16(0xffff, inet_checksum(d, 0));
}

static void test_transport_checksum(void)
{
  uint8_t f[100];
  size_t n = build_tcp(f, 5, TCP_SYN, 3); /* odd payload => odd segment length */
  TEST_ASSERT_EQUAL_size_t(14 + 20 + 23, n);
  TEST_ASSERT_EQUAL_UINT16(0, transport_checksum(SRC_IP, DST_IP, 6, f + 34, 23));
  f[34 + 20] ^= 1;
  TEST_ASSERT_NOT_EQUAL(0, transport_checksum(SRC_IP, DST_IP, 6, f + 34, 23));
  /* wrong pseudo header address also fails */
  f[34 + 20] ^= 1;
  TEST_ASSERT_NOT_EQUAL(0, transport_checksum(SRC_IP + 1, DST_IP, 6, f + 34, 23));
  TEST_ASSERT_NOT_EQUAL(0, transport_checksum(SRC_IP, DST_IP, 6, NULL, 23));
}

static void test_format_mac_and_ip(void)
{
  uint8_t mac[6] = {0x00, 0x22, 0x5f, 0x4d, 0xAB, 0x0f};
  char b[32];
  format_mac(mac, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:ab:0f", b);
  format_ip(0xc0a80001u, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("192.168.0.1", b);
  format_ip(0, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", b);
  format_ip(0xffffffffu, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", b);
  format_ip(0xc0a80001u, b, 5); /* truncates safely */
  TEST_ASSERT_EQUAL_STRING("192.", b);
}

static void test_format_tcp_flags(void)
{
  char b[16];
  format_tcp_flags(0, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("none", b);
  format_tcp_flags(TCP_SYN, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("S", b);
  format_tcp_flags(TCP_SYN | TCP_ACK, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("S.", b);
  format_tcp_flags(TCP_ACK, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING(".", b);
  format_tcp_flags(TCP_PSH | TCP_ACK, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("P.", b);
  format_tcp_flags(0xff, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", b);
  format_tcp_flags(TCP_FIN | TCP_RST, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("FR", b);
}

/* ------------------------------------------------------------------
 * Layer 3: decoding, flows, report
 * ------------------------------------------------------------------ */

static void test_decode_tcp_ok(void)
{
  uint8_t f[200];
  char d[256];
  size_t n = build_tcp(f, 5, TCP_SYN, 0);
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING(
      "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 len=0 cksum=ok", d);
}

static void test_decode_tcp_bad_checksum(void)
{
  uint8_t f[200];
  char d[256];
  size_t n = build_tcp(f, 5, TCP_ACK, 10);
  f[n - 1] ^= 0xff;
  decode(f, n, n, d, NULL);
  TEST_ASSERT_NOT_NULL(strstr(d, "len=10 cksum=bad"));
}

static void test_decode_tcp_with_ip_options(void)
{
  uint8_t f[200];
  char d[256];
  size_t n = build_tcp(f, 7, TCP_PSH | TCP_ACK, 5); /* transport header at byte 14+28 */
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING(
      "TCP 10.0.0.1:5000 > 10.0.0.2:80 [P.] seq=1 ack=0 win=1024 len=5 cksum=ok", d);
}

static void test_decode_ethernet_padding_ignored(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_tcp(f, 5, TCP_ACK, 0); /* 54 bytes */
  memset(f + n, 0, 6);
  decode(f, 60, 60, d, NULL);
  TEST_ASSERT_NOT_NULL(strstr(d, "len=0 cksum=ok"));
  /* garbage in the padding must not matter */
  memset(f + n, 0xab, 6);
  decode(f, 60, 60, d, NULL);
  TEST_ASSERT_NOT_NULL(strstr(d, "len=0 cksum=ok"));
}

static void test_decode_udp_padding_and_len(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_udp(f, 0, true); /* 42 bytes, padded to 60 */
  memset(f + n, 0, 18);
  decode(f, 60, 60, d, NULL);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=0 cksum=ok", d);
}

static void test_decode_snaplen_partial(void)
{
  uint8_t f[200];
  char d[256];
  size_t n = build_tcp(f, 5, TCP_ACK, 100);
  decode(f, 80, n, d, NULL); /* cut short by snaplen */
  TEST_ASSERT_NOT_NULL(strstr(d, "len=100 cksum=partial"));

  n = build_udp(f, 100, true);
  decode(f, 80, n, d, NULL);
  TEST_ASSERT_NOT_NULL(strstr(d, "len=100 cksum=partial"));

  /* the same cut without snaplen excuse is malformed */
  decode(f, 80, 80, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", d);
}

static void test_decode_udp_cksum_none(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_udp(f, 5, false);
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none", d);
  /* none beats partial */
  decode(f, 45, n, d, NULL);
  TEST_ASSERT_NOT_NULL(strstr(d, "cksum=none"));
}

static void test_decode_udp_bad_cksum(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_udp(f, 5, true);
  f[n - 1] ^= 0x55;
  decode(f, n, n, d, NULL);
  TEST_ASSERT_NOT_NULL(strstr(d, "cksum=bad"));
}

static void test_decode_arp(void)
{
  uint8_t f[60];
  char d[256];
  memset(f, 0, sizeof f);
  eth_header(f, 0x0806);
  make_arp(f + 14, 1);
  decode(f, 60, 60, d, NULL);
  TEST_ASSERT_EQUAL_STRING("ARP request who-has 5.6.7.8 tell 1.2.3.4", d);
  make_arp(f + 14, 2);
  decode(f, 60, 60, d, NULL);
  TEST_ASSERT_EQUAL_STRING("ARP reply 1.2.3.4 is-at aa:00:00:00:00:00", d);
  make_arp(f + 14, 3);
  decode(f, 60, 60, d, NULL);
  TEST_ASSERT_EQUAL_STRING("ARP op=3", d);
}

static void test_decode_other_ethertype(void)
{
  uint8_t f[60];
  char d[256];
  memset(f, 0, sizeof f);
  eth_header(f, 0x86dd);
  decode(f, 60, 60, d, NULL);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x86dd", d);
  eth_header(f, 0x0026);
  decode(f, 60, 60, d, NULL);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x0026", d);
}

static void test_decode_malformed_ethernet_arp(void)
{
  uint8_t f[60];
  char d[256];
  memset(f, 0, sizeof f);
  decode(f, 13, 13, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", d);
  decode(f, 0, 0, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", d);

  eth_header(f, 0x0806);
  make_arp(f + 14, 1);
  decode(f, 14 + 27, 14 + 27, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed ARP", d);
  put16(f + 14, 6);
  decode(f, 60, 60, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed ARP", d);
}

static void test_decode_malformed_ipv4(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_tcp(f, 5, TCP_SYN, 0);

  decode(f, 14 + 19, 14 + 19, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", d);

  f[14] = 0x65;
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", d);

  build_tcp(f, 5, TCP_SYN, 0);
  f[14] = 0x44;
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", d);

  build_tcp(f, 5, TCP_SYN, 0);
  f[14] = 0x4f; /* IHL 15 runs past the frame */
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", d);

  build_tcp(f, 5, TCP_SYN, 0);
  put16(f + 16, 10); /* total length shorter than header */
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", d);

  build_tcp(f, 5, TCP_SYN, 0);
  put16(f + 16, 400); /* total length longer than the frame */
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", d);
}

static void test_decode_bad_header_cksum(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_udp(f, 5, true);
  f[14 + 8] ^= 1; /* change TTL without fixing the checksum */
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum", d);
}

static void test_decode_fragments(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_udp(f, 5, true);
  ip_header(f + 14, 5, (uint16_t)(n - 14), 17, 0x2000); /* more fragments */
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment", d);
  ip_header(f + 14, 5, (uint16_t)(n - 14), 17, 0x00b9); /* offset only */
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment", d);
}

static void test_decode_other_protocol(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_udp(f, 5, true);
  ip_header(f + 14, 5, (uint16_t)(n - 14), 47, 0);
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=47", d);
}

static void test_decode_malformed_tcp(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_tcp(f, 5, TCP_SYN, 0);

  /* shorter than 20 TCP bytes: total length says 10 bytes of payload */
  ip_header(f + 14, 5, 30, 6, 0);
  decode(f, 14 + 30, 14 + 30, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", d);

  /* data offset under 5 */
  build_tcp(f, 5, TCP_SYN, 0);
  f[34 + 12] = 4 << 4;
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", d);

  /* header runs past the captured bytes */
  build_tcp(f, 5, TCP_SYN, 0);
  f[34 + 12] = 8 << 4;
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", d);
}

static void test_decode_malformed_udp(void)
{
  uint8_t f[100];
  char d[256];
  size_t n = build_udp(f, 5, true);

  ip_header(f + 14, 5, 25, 17, 0); /* 5 bytes of UDP */
  decode(f, 14 + 25, 14 + 25, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", d);

  build_udp(f, 5, true);
  put16(f + 34 + 4, 7);
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", d);

  build_udp(f, 5, true);
  put16(f + 34 + 4, 14);
  decode(f, n, n, d, NULL);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", d);
}

static void test_flow_table_both_directions(void)
{
  flow_table_t t;
  flow_table_init(&t);
  flow_table_add(&t, 6, SRC_IP, 5000, DST_IP, 80, 60);
  flow_table_add(&t, 6, DST_IP, 80, SRC_IP, 5000, 100);
  flow_table_add(&t, 17, SRC_IP, 5000, DST_IP, 80, 42); /* other protocol */
  flow_table_add(&t, 6, SRC_IP, 5001, DST_IP, 80, 7);   /* other port */
  TEST_ASSERT_EQUAL_size_t(3, t.count);
  TEST_ASSERT_EQUAL_UINT64(2, t.flows[0].packets);
  TEST_ASSERT_EQUAL_UINT64(160, t.flows[0].bytes);
  TEST_ASSERT_EQUAL_UINT32(SRC_IP, t.flows[0].a_ip); /* side A is the first sender */
  TEST_ASSERT_EQUAL_UINT16(5000, t.flows[0].a_port);

  char *buf = NULL;
  size_t sz = 0;
  FILE *fp = open_memstream(&buf, &sz);
  flow_table_print(&t, fp);
  fclose(fp);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=2 bytes=160\n"
                           "UDP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=42\n"
                           "TCP 10.0.0.1:5001 <> 10.0.0.2:80 packets=1 bytes=7\n",
                           buf);
  free(buf);
  flow_table_free(&t);
  TEST_ASSERT_NULL(t.flows);
  TEST_ASSERT_EQUAL_size_t(0, t.count);
}

static void test_flow_table_grows(void)
{
  flow_table_t t;
  flow_table_init(&t);
  for (uint16_t i = 0; i < 100; i++)
  {
    flow_table_add(&t, 6, SRC_IP, (uint16_t)(1000 + i), DST_IP, 80, 1);
  }
  TEST_ASSERT_EQUAL_size_t(100, t.count);
  flow_table_free(&t);
}

static void test_decode_updates_flows(void)
{
  uint8_t f[100];
  char d[256];
  flow_table_t t;
  flow_table_init(&t);
  size_t n = build_tcp(f, 5, TCP_SYN, 0);
  decode(f, n, 60, d, &t);
  n = build_udp(f, 4, true);
  decode(f, n, n, d, &t);
  /* a bad checksum still counts */
  n = build_udp(f, 4, true);
  f[n - 1] ^= 1;
  decode(f, n, n, d, &t);
  /* malformed does not */
  decode(f, 10, 10, d, &t);
  TEST_ASSERT_EQUAL_size_t(2, t.count);
  TEST_ASSERT_EQUAL_UINT64(1, t.flows[0].packets);
  TEST_ASSERT_EQUAL_UINT64(60, t.flows[0].bytes); /* original length, not captured */
  TEST_ASSERT_EQUAL_UINT64(2, t.flows[1].packets);
  flow_table_free(&t);
}

/* run a capture through run_report with tmpfile()s and return the text. */
static int report(const uint8_t *data, size_t len, bool summary, char *out, size_t outcap,
                  char *err, size_t errcap)
{
  FILE *fo = tmpfile();
  FILE *fe = tmpfile();
  TEST_ASSERT_NOT_NULL(fo);
  TEST_ASSERT_NOT_NULL(fe);
  int rc = run_report(data, len, summary, fo, fe);
  fflush(fo);
  fflush(fe);
  rewind(fo);
  rewind(fe);
  size_t n = fread(out, 1, outcap - 1, fo);
  out[n] = '\0';
  n = fread(err, 1, errcap - 1, fe);
  err[n] = '\0';
  fclose(fo);
  fclose(fe);
  return rc;
}

static size_t sample_capture(uint8_t *file, bool big)
{
  uint8_t f[200];
  size_t n = file_header(file, big, 65535);
  size_t fl = build_tcp(f, 5, TCP_SYN, 0);
  n = add_record(file, n, big, 1000, 500000, f, (uint32_t)fl, (uint32_t)fl);
  fl = build_udp(f, 5, true);
  n = add_record(file, n, big, 1001, 250, f, (uint32_t)fl, (uint32_t)fl);
  return n;
}

static void test_run_report_full(void)
{
  uint8_t file[1000];
  char out[2000], err[200];
  size_t n = sample_capture(file, false);
  TEST_ASSERT_EQUAL_INT(0, report(file, n, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING(
      "1 0.000000 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 len=0 cksum=ok\n"
      "2 0.500250 UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok\n"
      "\n"
      "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n"
      "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n",
      out);
  TEST_ASSERT_EQUAL_STRING("", err);

  /* big endian file gives the same report */
  char out2[2000];
  n = sample_capture(file, true);
  TEST_ASSERT_EQUAL_INT(0, report(file, n, false, out2, sizeof out2, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING(out, out2);
}

static void test_run_report_summary_only(void)
{
  uint8_t file[1000];
  char out[2000], err[200];
  size_t n = sample_capture(file, false);
  TEST_ASSERT_EQUAL_INT(0, report(file, n, true, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n"
                           "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n",
                           out);
}

static void test_run_report_empty_capture(void)
{
  uint8_t file[24];
  char out[100], err[100];
  file_header(file, false, 65535);
  TEST_ASSERT_EQUAL_INT(0, report(file, 24, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("\n", out);
  TEST_ASSERT_EQUAL_INT(0, report(file, 24, true, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("", out);
}

static void test_run_report_truncated_file(void)
{
  uint8_t file[1000];
  char out[2000], err[200];
  size_t n = sample_capture(file, false);

  /* cut inside record 2's data: frame 1 printed, no summary, message names frame 2 */
  TEST_ASSERT_EQUAL_INT(2, report(file, n - 3, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_NOT_NULL(strstr(out, "1 0.000000 TCP"));
  TEST_ASSERT_NULL(strstr(out, "2 0."));
  TEST_ASSERT_NULL(strstr(out, "packets="));
  TEST_ASSERT_NOT_NULL(strstr(err, "frame 2"));

  /* cut inside record 2's header */
  size_t first_end = n - (16 + (14 + 20 + 8 + 5));
  TEST_ASSERT_EQUAL_INT(2, report(file, first_end + 5, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_NOT_NULL(strstr(err, "frame 2"));
  TEST_ASSERT_NOT_NULL(strstr(err, "record header"));
}

static void test_run_report_bad_files(void)
{
  uint8_t file[40] = {0};
  char out[200], err[200];
  TEST_ASSERT_EQUAL_INT(2, report(file, 7, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_NOT_NULL(strstr(err, "shorter"));
  TEST_ASSERT_EQUAL_STRING("", out);
  TEST_ASSERT_EQUAL_INT(2, report(file, 40, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_NOT_NULL(strstr(err, "magic"));
  file[0] = 0x0a;
  file[1] = 0x0d;
  file[2] = 0x0d;
  file[3] = 0x0a;
  TEST_ASSERT_EQUAL_INT(2, report(file, 40, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_NOT_NULL(strstr(err, "pcapng"));
}

static void test_run_report_timestamp_math(void)
{
  uint8_t file[300];
  uint8_t f[20] = {0};
  char out[500], err[100];
  size_t n = file_header(file, false, 65535);
  n = add_record(file, n, false, 5, 999999, f, 5, 5);
  n = add_record(file, n, false, 7, 1, f, 5, 5);
  TEST_ASSERT_EQUAL_INT(0, report(file, n, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_NOT_NULL(strstr(out, "1 0.000000 malformed Ethernet\n"));
  TEST_ASSERT_NOT_NULL(strstr(out, "2 1.000002 malformed Ethernet\n"));
}

static void test_null_arguments(void)
{
  uint8_t b[64] = {0};
  eth_hdr_t e;
  arp_pkt_t a;
  ipv4_hdr_t ip;
  tcp_hdr_t tc;
  udp_hdr_t u;
  pcap_reader_t r;
  make_arp(b, 1);
  TEST_ASSERT_FALSE(eth_parse(b, 64, NULL));
  TEST_ASSERT_FALSE(arp_parse(b, 64, NULL));
  TEST_ASSERT_FALSE(ipv4_parse(b, 64, false, NULL));
  TEST_ASSERT_FALSE(tcp_parse(b, 64, NULL));
  TEST_ASSERT_FALSE(udp_parse(b, 64, 64, NULL));
  TEST_ASSERT_FALSE(eth_parse(NULL, 64, &e));
  TEST_ASSERT_FALSE(arp_parse(NULL, 64, &a));
  TEST_ASSERT_FALSE(ipv4_parse(NULL, 64, false, &ip));
  TEST_ASSERT_FALSE(tcp_parse(NULL, 64, &tc));
  TEST_ASSERT_FALSE(udp_parse(NULL, 64, 64, &u));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, NULL, 30));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, NULL, 0));
}

static void test_flow_table_near_misses(void)
{
  /* Each add differs from flow 0 in exactly one field, in each direction,
   * so none of them may be merged into it. */
  flow_table_t t;
  flow_table_init(&t);
  flow_table_add(&t, 6, SRC_IP, 5000, DST_IP, 80, 1);
  flow_table_add(&t, 6, SRC_IP + 5, 5000, DST_IP, 80, 1); /* fwd: a_ip differs */
  flow_table_add(&t, 6, SRC_IP, 5009, DST_IP, 80, 1);     /* fwd: a_port differs */
  flow_table_add(&t, 6, SRC_IP, 5000, DST_IP + 5, 80, 1); /* fwd: b_ip differs */
  flow_table_add(&t, 6, SRC_IP, 5000, DST_IP, 81, 1);     /* fwd: b_port differs */
  flow_table_add(&t, 6, DST_IP + 7, 80, SRC_IP, 5000, 1); /* rev: a_ip differs */
  flow_table_add(&t, 6, DST_IP, 87, SRC_IP, 5000, 1);     /* rev: a_port differs */
  flow_table_add(&t, 6, DST_IP, 80, SRC_IP + 7, 5000, 1); /* rev: b_ip differs */
  flow_table_add(&t, 6, DST_IP, 80, SRC_IP, 5007, 1);     /* rev: b_port differs */
  TEST_ASSERT_EQUAL_size_t(9, t.count);
  TEST_ASSERT_EQUAL_UINT64(1, t.flows[0].packets);
  TEST_ASSERT_FALSE(t.oom);
  /* and the real reverse direction still merges */
  flow_table_add(&t, 6, DST_IP, 80, SRC_IP, 5000, 1);
  TEST_ASSERT_EQUAL_size_t(9, t.count);
  TEST_ASSERT_EQUAL_UINT64(2, t.flows[0].packets);
  flow_table_free(&t);
}

static void test_run_report_timestamp_goes_backwards(void)
{
  uint8_t file[300];
  uint8_t f[20] = {0};
  char out[500], err[100];
  size_t n = file_header(file, false, 65535);
  n = add_record(file, n, false, 10, 0, f, 5, 5);
  n = add_record(file, n, false, 9, 0, f, 5, 5);
  TEST_ASSERT_EQUAL_INT(0, report(file, n, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_NOT_NULL(strstr(out, "2 0.000000 malformed Ethernet\n"));
}

int main(void)
{
  UNITY_BEGIN();
  /* layer 1 */
  RUN_TEST(test_pcap_little_endian);
  RUN_TEST(test_pcap_big_endian);
  RUN_TEST(test_pcap_empty_capture);
  RUN_TEST(test_pcap_cut_in_file_header);
  RUN_TEST(test_pcap_bad_header_fields);
  RUN_TEST(test_pcap_pcapng_detected);
  RUN_TEST(test_pcap_cut_in_record_header);
  RUN_TEST(test_pcap_cut_in_record_data);
  RUN_TEST(test_pcap_huge_caplen_is_rejected);
  RUN_TEST(test_pcap_caplen_over_origlen);
  RUN_TEST(test_pcap_strerror);
  /* layer 2 */
  RUN_TEST(test_eth_parse);
  RUN_TEST(test_arp_parse);
  RUN_TEST(test_arp_parse_malformed);
  RUN_TEST(test_ipv4_parse);
  RUN_TEST(test_ipv4_parse_options_and_fragment_bits);
  RUN_TEST(test_ipv4_parse_malformed);
  RUN_TEST(test_ipv4_parse_snaplen_excuses_long_total);
  RUN_TEST(test_tcp_parse);
  RUN_TEST(test_tcp_parse_malformed);
  RUN_TEST(test_udp_parse);
  RUN_TEST(test_udp_parse_malformed);
  RUN_TEST(test_checksum_known_vector);
  RUN_TEST(test_checksum_odd_length);
  RUN_TEST(test_checksum_multiple_carries);
  RUN_TEST(test_checksum_empty_and_null);
  RUN_TEST(test_transport_checksum);
  RUN_TEST(test_format_mac_and_ip);
  RUN_TEST(test_format_tcp_flags);
  /* layer 3 */
  RUN_TEST(test_decode_tcp_ok);
  RUN_TEST(test_decode_tcp_bad_checksum);
  RUN_TEST(test_decode_tcp_with_ip_options);
  RUN_TEST(test_decode_ethernet_padding_ignored);
  RUN_TEST(test_decode_udp_padding_and_len);
  RUN_TEST(test_decode_snaplen_partial);
  RUN_TEST(test_decode_udp_cksum_none);
  RUN_TEST(test_decode_udp_bad_cksum);
  RUN_TEST(test_decode_arp);
  RUN_TEST(test_decode_other_ethertype);
  RUN_TEST(test_decode_malformed_ethernet_arp);
  RUN_TEST(test_decode_malformed_ipv4);
  RUN_TEST(test_decode_bad_header_cksum);
  RUN_TEST(test_decode_fragments);
  RUN_TEST(test_decode_other_protocol);
  RUN_TEST(test_decode_malformed_tcp);
  RUN_TEST(test_decode_malformed_udp);
  RUN_TEST(test_flow_table_both_directions);
  RUN_TEST(test_flow_table_grows);
  RUN_TEST(test_decode_updates_flows);
  RUN_TEST(test_run_report_full);
  RUN_TEST(test_run_report_summary_only);
  RUN_TEST(test_run_report_empty_capture);
  RUN_TEST(test_run_report_truncated_file);
  RUN_TEST(test_run_report_bad_files);
  RUN_TEST(test_run_report_timestamp_math);
  RUN_TEST(test_run_report_timestamp_goes_backwards);
  RUN_TEST(test_null_arguments);
  RUN_TEST(test_flow_table_near_misses);
  return UNITY_END();
}

```

## Scripts Files
Report generated on 12/05/2026 at 21:16:28


---

## End of Report

SHA-256 Hash of the report: a1690d1e5d08667ecc97be8745bbce0635fd58f59523aeb6948cb116400ca297

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: anthonyoffire/cs425-p4
- The repository visibility is public.
- The workflow was triggered by anthonyoffire
