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
