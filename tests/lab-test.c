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
