/*
 * SNI-Spoofing / DPI-bypass TCP forwarder in C
 * Rewrite of the Go implementation.
 *
 * Linux: uses AF_PACKET raw sockets (requires CAP_NET_RAW / root).
 *
 * Compile: gcc -O2 -Wall -pthread -o sni_spoof sni_spoof.c -ljson-c
 *    or:   make
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* ============== Configuration ============== */

typedef struct {
  char listen_host[64];
  int listen_port;
  char connect_ip[64];
  int connect_port;
  char fake_sni[256];
} Config;

static Config cfg;
static uint32_t local_ip;
static uint32_t connect_ip;
static int iface_idx;
static char iface_name[IF_NAMESIZE];
static int raw_fd;

/* ============== TLS ClientHello Template ============== */

static const uint8_t tpl_hex_body[] = {
    0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03, 0x41,
    0xd5, 0xb5, 0x49, 0xd9, 0xcd, 0x1a, 0xdf, 0xa7, 0x29, 0x6c, 0x84, 0x18,
    0xd1, 0x57, 0xdc, 0x7b, 0x62, 0x4c, 0x84, 0x28, 0x24, 0xff, 0x49, 0x3b,
    0x93, 0x75, 0xbb, 0x48, 0xd3, 0x4f, 0x2b, 0x20, 0xbf, 0x01, 0x8b, 0xcc,
    0x90, 0xa7, 0xc8, 0x9a, 0x23, 0x00, 0x94, 0x81, 0x5a, 0xd0, 0xc1, 0x5b,
    0x73, 0x6e, 0x38, 0xc0, 0x12, 0x09, 0xd7, 0x2d, 0x28, 0x2c, 0xb5, 0xe2,
    0x10, 0x53, 0x28, 0x15, 0x00, 0x24, 0x13, 0x02, 0x13, 0x03, 0x13, 0x01,
    0xc0, 0x2c, 0xc0, 0x30, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8,
    0xc0, 0x24, 0xc0, 0x28, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x9f, 0x00, 0x9e,
    0x00, 0x6b, 0x00, 0x67, 0x00, 0xff, 0x01, 0x00, 0x01, 0x8f, 0x00, 0x00,
    0x00, 0x0b, 0x00, 0x09, 0x00, 0x00, 0x06, 0x6d, 0x63, 0x69, 0x2e, 0x69,
    0x72, 0x00, 0x0b, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02, 0x00, 0x0a, 0x00,
    0x16, 0x00, 0x14, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x1e, 0x00, 0x19, 0x00,
    0x18, 0x01, 0x00, 0x01, 0x01, 0x01, 0x02, 0x01, 0x03, 0x01, 0x04, 0x00,
    0x23, 0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 0x68, 0x32,
    0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31, 0x00, 0x16, 0x00,
    0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x2a, 0x00, 0x28, 0x04,
    0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x07, 0x08, 0x08, 0x08, 0x09, 0x08,
    0x0a, 0x08, 0x0b, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05,
    0x01, 0x06, 0x01, 0x03, 0x03, 0x03, 0x01, 0x03, 0x02, 0x04, 0x02, 0x05,
    0x02, 0x06, 0x02, 0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03,
    0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24,
    0x00, 0x1d, 0x00, 0x20, 0x43, 0x5b, 0xac, 0xc4, 0xd0, 0x5f, 0x9d, 0x41,
    0xfe, 0xf4, 0x4a, 0xb3, 0xad, 0x55, 0x61, 0x6c, 0x36, 0xe0, 0x61, 0x34,
    0x73, 0xe2, 0x33, 0x87, 0x70, 0xef, 0xda, 0xa9, 0x86, 0x93, 0xd2, 0x17,
    0x00, 0x15, 0x00, 0xd5};

#define CLIENT_HELLO_SIZE 517
#define MAX_SNI_LEN 219

static uint8_t prebuilt_fake[CLIENT_HELLO_SIZE];

static void build_client_hello(const char* sni, uint8_t* out) {
  size_t sni_len = strlen(sni);
  if (sni_len > MAX_SNI_LEN) {
    fprintf(stderr, "SNI too long\n");
    exit(1);
  }

  uint8_t random[32], sess_id[32], key_share[32];
  FILE* urand = fopen("/dev/urandom", "r");
  if (!urand || fread(random, 1, 32, urand) != 32 ||
      fread(sess_id, 1, 32, urand) != 32 ||
      fread(key_share, 1, 32, urand) != 32) {
    fprintf(stderr, "Failed to read random data\n");
    if (urand) fclose(urand);
    exit(1);
  }
  fclose(urand);

  size_t pad_len = MAX_SNI_LEN - sni_len;
  size_t pos = 0;

  /* TLS record header */
  memcpy(out + pos, tpl_hex_body, 11);
  pos += 11;
  /* Random */
  memcpy(out + pos, random, 32);
  pos += 32;
  /* Session ID length + ID */
  out[pos++] = 0x20;
  memcpy(out + pos, sess_id, 32);
  pos += 32;
  /* Cipher suites etc */
  memcpy(out + pos, tpl_hex_body + 76, 44);
  pos += 44;
  /* SNI extension */
  out[pos++] = (uint8_t)((sni_len + 5) >> 8);
  out[pos++] = (uint8_t)(sni_len + 5);
  out[pos++] = (uint8_t)((sni_len + 3) >> 8);
  out[pos++] = (uint8_t)(sni_len + 3);
  out[pos++] = 0x00;
  out[pos++] = (uint8_t)(sni_len >> 8);
  out[pos++] = (uint8_t)sni_len;
  memcpy(out + pos, sni, sni_len);
  pos += sni_len;
  /* More extensions */
  memcpy(out + pos, tpl_hex_body + 133, 135);
  pos += 135;
  /* Key share */
  memcpy(out + pos, key_share, 32);
  pos += 32;
  /* Padding extension */
  out[pos++] = 0x00;
  out[pos++] = 0x15;
  out[pos++] = (uint8_t)(pad_len >> 8);
  out[pos++] = (uint8_t)pad_len;
  memset(out + pos, 0, pad_len);
  pos += pad_len;

  if (pos != CLIENT_HELLO_SIZE) {
    fprintf(stderr, "ClientHello size mismatch: %zu\n", pos);
    exit(1);
  }
}

/* ============== Per-connection state ============== */

#define MAX_PORTS 65536

typedef struct {
  pthread_mutex_t mu;
  uint32_t syn_seq;
  bool active;
  bool fake_sent;
  bool confirmed;
  pthread_cond_t done_cond;
} PortState;

static PortState ports[MAX_PORTS];

static void init_ports(void) {
  for (int i = 0; i < MAX_PORTS; i++) {
    pthread_mutex_init(&ports[i].mu, NULL);
    pthread_cond_init(&ports[i].done_cond, NULL);
    ports[i].active = false;
    ports[i].fake_sent = false;
    ports[i].confirmed = false;
  }
}

/* ============== Checksums ============== */

static uint16_t ip_checksum(const void* buf, size_t len) {
  const uint16_t* p = buf;
  uint32_t sum = 0;
  while (len > 1) {
    sum += *p++;
    len -= 2;
  }
  if (len == 1) {
    sum += *(const uint8_t*)p;
  }
  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return ~sum;
}

static uint16_t tcp_checksum(const struct iphdr* iph, const void* tcp_seg,
                             size_t tcp_len) {
  uint8_t pseudo[12];
  memcpy(pseudo + 0, &iph->saddr, 4);
  memcpy(pseudo + 4, &iph->daddr, 4);
  pseudo[8] = 0;
  pseudo[9] = IPPROTO_TCP;
  pseudo[10] = (tcp_len >> 8) & 0xff;
  pseudo[11] = tcp_len & 0xff;

  uint32_t sum = 0;
  const uint16_t* p = (const uint16_t*)pseudo;
  for (size_t i = 0; i < 6; i++) {
    sum += p[i];
  }

  p = tcp_seg;
  size_t len = tcp_len;
  while (len > 1) {
    sum += *p++;
    len -= 2;
  }
  if (len == 1) {
    sum += *(const uint8_t*)p;
  }

  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return ~sum;
}

/* ============== Raw socket operations ============== */

static int open_raw(void) {
  raw_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  if (raw_fd < 0) {
    perror("socket(AF_PACKET)");
    return -1;
  }

  struct sockaddr_ll sll = {0};
  sll.sll_family = AF_PACKET;
  sll.sll_protocol = htons(ETH_P_ALL);
  sll.sll_ifindex = iface_idx;

  if (bind(raw_fd, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
    perror("bind");
    close(raw_fd);
    return -1;
  }

  return 0;
}

static ssize_t recv_frame(uint8_t* buf, size_t len) {
  while (1) {
    ssize_t n = recvfrom(raw_fd, buf, len, 0, NULL, NULL);
    if (n < 0 && errno == EINTR) continue;
    return n;
  }
}

static int send_frame(const uint8_t* frame, size_t len) {
  struct sockaddr_ll sll = {0};
  sll.sll_family = AF_PACKET;
  sll.sll_protocol = htons(ETH_P_IP);
  sll.sll_ifindex = iface_idx;
  sll.sll_halen = 6;
  memcpy(sll.sll_addr, frame, 6); /* Dest MAC */

  if (sendto(raw_fd, frame, len, 0, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
    perror("sendto");
    return -1;
  }
  return 0;
}

/* ============== Build and inject fake frame ============== */

static void build_fake_frame(const uint8_t* tpl_frame, uint32_t isn,
                             const uint8_t* fake, size_t fake_len, uint8_t* out,
                             size_t* out_len) {
  const int ip_off = 14;
  const struct iphdr* orig_ip = (const struct iphdr*)(tpl_frame + ip_off);
  size_t ihl = orig_ip->ihl * 4;
  const int tcp_off = ip_off + ihl;
  const struct tcphdr* orig_tcp = (const struct tcphdr*)(tpl_frame + tcp_off);
  size_t tcp_hdr_len = orig_tcp->doff * 4;
  size_t hdr_total = tcp_off + tcp_hdr_len;

  /* Copy headers + append fake payload */
  memcpy(out, tpl_frame, hdr_total);
  memcpy(out + hdr_total, fake, fake_len);
  *out_len = hdr_total + fake_len;

  /* Fix IP header */
  struct iphdr* ip = (struct iphdr*)(out + ip_off);
  ip->tot_len = htons(*out_len - ip_off);
  ip->id = htons(ntohs(ip->id) + 1);
  ip->check = 0;
  ip->check = ip_checksum(ip, ihl);

  /* Fix TCP header */
  struct tcphdr* tcp = (struct tcphdr*)(out + tcp_off);
  tcp->psh = 1;
  uint32_t seq = isn + 1 - (uint32_t)fake_len;
  tcp->seq = htonl(seq);
  tcp->check = 0;
  tcp->check = tcp_checksum(ip, tcp, *out_len - tcp_off);
}

typedef struct {
  uint8_t tpl[2048];
  uint32_t syn_seq;
  uint16_t port;
} InjectArgs;

static void* inject_thread(void* arg) {
  InjectArgs* args = arg;

  /* Wait 1ms (matches Python version) */
  usleep(1000);

  uint8_t frame[2048];
  size_t frame_len;
  build_fake_frame(args->tpl, args->syn_seq, prebuilt_fake, CLIENT_HELLO_SIZE,
                   frame, &frame_len);

  if (send_frame(frame, frame_len) == 0) {
    printf("port=%d: injected fake ClientHello sni=%s seq=%u (ISN=%u)\n",
           args->port, cfg.fake_sni, args->syn_seq + 1 - CLIENT_HELLO_SIZE,
           args->syn_seq);
  }

  free(args);
  return NULL;
}

/* ============== Sniffer loop ============== */

static void* sniff_loop(void* arg) {
  (void)arg;
  uint8_t buf[65536];

  while (1) {
    ssize_t n = recv_frame(buf, sizeof(buf));
    if (n < 0) {
      perror("recv_frame");
      continue;
    }
    if (n < 14 + 20 + 20) continue;

    /* Check EtherType = IPv4 */
    uint16_t ethertype = ntohs(*(uint16_t*)(buf + 12));
    if (ethertype != ETH_P_IP) continue;

    struct iphdr* ip = (struct iphdr*)(buf + 14);
    if (ip->version != 4 || ip->protocol != IPPROTO_TCP) continue;

    size_t ihl = ip->ihl * 4;
    struct tcphdr* tcp = (struct tcphdr*)(buf + 14 + ihl);
    size_t tcp_hdr_len = tcp->doff * 4;
    size_t plen = ntohs(ip->tot_len) - ihl - tcp_hdr_len;

    bool outbound = (ip->saddr == local_ip && ip->daddr == connect_ip);
    bool inbound = (ip->saddr == connect_ip && ip->daddr == local_ip);

    if (outbound) {
      uint16_t src_port = ntohs(tcp->source);
      uint32_t seq = ntohl(tcp->seq);

      /* SYN only */
      if (tcp->syn && !tcp->ack) {
        pthread_mutex_lock(&ports[src_port].mu);
        ports[src_port].syn_seq = seq;
        ports[src_port].active = true;
        ports[src_port].fake_sent = false;
        ports[src_port].confirmed = false;
        pthread_mutex_unlock(&ports[src_port].mu);
        printf("[sniff] OUT SYN  port=%d isn=%u\n", src_port, seq);
        continue;
      }

      /* 3rd-handshake ACK: ACK only, no payload */
      if (tcp->ack && !tcp->syn && !tcp->fin && !tcp->rst && plen == 0) {
        pthread_mutex_lock(&ports[src_port].mu);
        if (!ports[src_port].active || ports[src_port].fake_sent) {
          pthread_mutex_unlock(&ports[src_port].mu);
          continue;
        }
        ports[src_port].fake_sent = true;
        uint32_t syn_seq = ports[src_port].syn_seq;
        pthread_mutex_unlock(&ports[src_port].mu);

        printf("[sniff] OUT ACK  port=%d seq=%u\n", src_port, seq);

        /* Spawn injection thread */
        InjectArgs* args = malloc(sizeof(InjectArgs));
        memcpy(args->tpl, buf, n);
        args->syn_seq = syn_seq;
        args->port = src_port;

        pthread_t tid;
        pthread_create(&tid, NULL, inject_thread, args);
        pthread_detach(tid);
      }
    }

    if (inbound) {
      uint16_t dst_port = ntohs(tcp->dest);
      uint32_t ack_num = ntohl(tcp->ack_seq);

      /* ACK confirming server ignored fake */
      if (tcp->ack && !tcp->syn && !tcp->fin && !tcp->rst && plen == 0) {
        pthread_mutex_lock(&ports[dst_port].mu);
        if (ports[dst_port].active && ports[dst_port].fake_sent &&
            ack_num == ports[dst_port].syn_seq + 1 &&
            !ports[dst_port].confirmed) {
          ports[dst_port].confirmed = true;
          pthread_cond_signal(&ports[dst_port].done_cond);
          printf("[sniff] port=%d: CONFIRMED server acked isn+1=%u\n", dst_port,
                 ports[dst_port].syn_seq + 1);
        }
        pthread_mutex_unlock(&ports[dst_port].mu);
      }
    }
  }
  return NULL;
}

/* ============== TCP Relay ============== */

static void* relay_c2s(void* arg) {
  int* fds = arg;
  int client_fd = fds[0];
  int server_fd = fds[1];
  char buf[65536];
  ssize_t n;

  while ((n = read(client_fd, buf, sizeof(buf))) > 0) {
    ssize_t w = 0;
    while (w < n) {
      ssize_t r = write(server_fd, buf + w, n - w);
      if (r <= 0) goto done;
      w += r;
    }
  }
done:
  shutdown(server_fd, SHUT_WR);
  return NULL;
}

static void* relay_s2c(void* arg) {
  int* fds = arg;
  int client_fd = fds[0];
  int server_fd = fds[1];
  char buf[65536];
  ssize_t n;

  while ((n = read(server_fd, buf, sizeof(buf))) > 0) {
    ssize_t w = 0;
    while (w < n) {
      ssize_t r = write(client_fd, buf + w, n - w);
      if (r <= 0) goto done;
      w += r;
    }
  }
done:
  shutdown(client_fd, SHUT_WR);
  return NULL;
}

static void* handle_client(void* arg) {
  int client_fd = *(int*)arg;
  free(arg);

  /* Connect to remote server */
  int server_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (server_fd < 0) {
    perror("socket");
    close(client_fd);
    return NULL;
  }

  /* Bind to local IP */
  struct sockaddr_in local_addr = {0};
  local_addr.sin_family = AF_INET;
  local_addr.sin_addr.s_addr = local_ip;
  local_addr.sin_port = 0; /* Ephemeral port */
  if (bind(server_fd, (struct sockaddr*)&local_addr, sizeof(local_addr)) < 0) {
    perror("bind local");
    close(server_fd);
    close(client_fd);
    return NULL;
  }

  struct sockaddr_in server_addr = {0};
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = connect_ip;
  server_addr.sin_port = htons(cfg.connect_port);

  struct timeval tv = {5, 0};
  setsockopt(server_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  if (connect(server_fd, (struct sockaddr*)&server_addr, sizeof(server_addr)) <
      0) {
    perror("connect");
    close(server_fd);
    close(client_fd);
    return NULL;
  }

  /* Get local port */
  struct sockaddr_in bound;
  socklen_t bound_len = sizeof(bound);
  getsockname(server_fd, (struct sockaddr*)&bound, &bound_len);
  uint16_t port = ntohs(bound.sin_port);

  /* Wait for sniffer to register */
  for (int i = 0; i < 100; i++) {
    pthread_mutex_lock(&ports[port].mu);
    bool active = ports[port].active;
    pthread_mutex_unlock(&ports[port].mu);
    if (active) break;
    usleep(1000);
  }

  /* Wait up to 2s for confirmation */
  pthread_mutex_lock(&ports[port].mu);
  if (!ports[port].confirmed) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 2;
    pthread_cond_timedwait(&ports[port].done_cond, &ports[port].mu, &ts);
  }
  bool confirmed = ports[port].confirmed;
  pthread_mutex_unlock(&ports[port].mu);

  if (!confirmed) {
    printf("port=%d: timeout waiting for server ACK; aborting\n", port);
    close(server_fd);
    close(client_fd);
    return NULL;
  }

  printf("port=%d: fake confirmed, starting relay\n", port);

  /* Start relay threads */
  int fds[2] = {client_fd, server_fd};
  pthread_t t1, t2;
  pthread_create(&t1, NULL, relay_c2s, fds);
  pthread_create(&t2, NULL, relay_s2c, fds);

  pthread_join(t1, NULL);
  pthread_join(t2, NULL);

  close(server_fd);
  close(client_fd);

  /* Cleanup state */
  pthread_mutex_lock(&ports[port].mu);
  ports[port].active = false;
  pthread_mutex_unlock(&ports[port].mu);

  return NULL;
}

/* ============== Utility ============== */

static int get_local_ip_and_iface(const char* target_ip) {
  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0) return -1;

  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(53);
  inet_pton(AF_INET, target_ip, &addr.sin_addr);

  if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
    close(sock);
    return -1;
  }

  struct sockaddr_in local;
  socklen_t len = sizeof(local);
  getsockname(sock, (struct sockaddr*)&local, &len);
  local_ip = local.sin_addr.s_addr;
  close(sock);

  /* Find interface */
  struct if_nameindex* ifs = if_nameindex();
  if (!ifs) return -1;

  for (struct if_nameindex* p = ifs; p->if_index != 0; p++) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strncpy(ifr.ifr_name, p->if_name, IFNAMSIZ - 1);
    if (ioctl(s, SIOCGIFADDR, &ifr) == 0) {
      struct sockaddr_in* sin = (struct sockaddr_in*)&ifr.ifr_addr;
      if (sin->sin_addr.s_addr == local_ip) {
        strncpy(iface_name, p->if_name, IF_NAMESIZE - 1);
        iface_idx = p->if_index;
        close(s);
        if_freenameindex(ifs);
        return 0;
      }
    }
    close(s);
  }
  if_freenameindex(ifs);
  return -1;
}

static int load_config(const char* path) {
  FILE* f = fopen(path, "r");
  if (!f) {
    perror("fopen config");
    return -1;
  }

  fseek(f, 0, SEEK_END);
  long len = ftell(f);
  fseek(f, 0, SEEK_SET);
  char* buf = malloc(len + 1);
  if (fread(buf, 1, len, f) != (size_t)len) {
    fprintf(stderr, "Failed to read config file\n");
    free(buf);
    fclose(f);
    return -1;
  }
  buf[len] = '\0';
  fclose(f);

  struct json_object* root = json_tokener_parse(buf);
  free(buf);
  if (!root) {
    fprintf(stderr, "Failed to parse JSON config\n");
    return -1;
  }

  struct json_object* val;
  if (json_object_object_get_ex(root, "LISTEN_HOST", &val))
    strncpy(cfg.listen_host, json_object_get_string(val),
            sizeof(cfg.listen_host) - 1);
  if (json_object_object_get_ex(root, "LISTEN_PORT", &val))
    cfg.listen_port = json_object_get_int(val);
  if (json_object_object_get_ex(root, "CONNECT_IP", &val))
    strncpy(cfg.connect_ip, json_object_get_string(val),
            sizeof(cfg.connect_ip) - 1);
  if (json_object_object_get_ex(root, "CONNECT_PORT", &val))
    cfg.connect_port = json_object_get_int(val);
  if (json_object_object_get_ex(root, "FAKE_SNI", &val))
    strncpy(cfg.fake_sni, json_object_get_string(val),
            sizeof(cfg.fake_sni) - 1);

  json_object_put(root);
  return 0;
}

/* ============== Main ============== */

int main(int argc, char** argv) {
  signal(SIGPIPE, SIG_IGN);

  const char* config_path = "config.json";
  if (argc > 1) config_path = argv[1];

  if (load_config(config_path) < 0) {
    return 1;
  }

  if (inet_pton(AF_INET, cfg.connect_ip, &connect_ip) != 1) {
    fprintf(stderr, "Invalid CONNECT_IP: %s\n", cfg.connect_ip);
    return 1;
  }

  if (get_local_ip_and_iface(cfg.connect_ip) < 0) {
    fprintf(stderr, "Failed to determine local IP and interface\n");
    return 1;
  }

  if (open_raw() < 0) {
    return 1;
  }

  init_ports();
  build_client_hello(cfg.fake_sni, prebuilt_fake);

  char local_ip_str[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &local_ip, local_ip_str, sizeof(local_ip_str));
  printf("iface=%s ifindex=%d local=%s remote=%s:%d listen=%s:%d fake_sni=%s\n",
         iface_name, iface_idx, local_ip_str, cfg.connect_ip, cfg.connect_port,
         cfg.listen_host, cfg.listen_port, cfg.fake_sni);

  /* Start sniffer thread */
  pthread_t sniff_tid;
  pthread_create(&sniff_tid, NULL, sniff_loop, NULL);

  /* Listen for connections */
  int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (listen_fd < 0) {
    perror("socket listen");
    return 1;
  }

  int opt = 1;
  setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

  struct sockaddr_in listen_addr = {0};
  listen_addr.sin_family = AF_INET;
  inet_pton(AF_INET, cfg.listen_host, &listen_addr.sin_addr);
  listen_addr.sin_port = htons(cfg.listen_port);

  if (bind(listen_fd, (struct sockaddr*)&listen_addr, sizeof(listen_addr)) <
      0) {
    perror("bind listen");
    return 1;
  }

  if (listen(listen_fd, 128) < 0) {
    perror("listen");
    return 1;
  }

  printf("Listening on %s:%d\n", cfg.listen_host, cfg.listen_port);

  while (1) {
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);
    int client_fd =
        accept(listen_fd, (struct sockaddr*)&client_addr, &client_len);
    if (client_fd < 0) {
      perror("accept");
      continue;
    }

    int* fd_ptr = malloc(sizeof(int));
    *fd_ptr = client_fd;

    pthread_t tid;
    pthread_create(&tid, NULL, handle_client, fd_ptr);
    pthread_detach(tid);
  }

  return 0;
}
