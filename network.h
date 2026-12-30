// Passive connection sensors. No reads from peers, no authentication dialogue.
static SOCKET listeners[8];
static int listener_count;
static void owner(int port, char *out, size_t cap) {
#ifdef _WIN32
  DWORD size = 0;
  GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER,
                      0);
  MIB_TCPTABLE_OWNER_PID *rows = malloc(size);
  if (rows && !GetExtendedTcpTable(rows, &size, FALSE, AF_INET,
                                   TCP_TABLE_OWNER_PID_LISTENER, 0)) {
    for (DWORD i = 0; i < rows->dwNumEntries; i++) {
      MIB_TCPROW_OWNER_PID row = rows->table[i];
      if (ntohs((u_short)row.dwLocalPort) != port)
        continue;
      HANDLE h =
          OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, row.dwOwningPid);
      char name[512] = "unknown";
      DWORD n = sizeof name;
      if (h) {
        QueryFullProcessImageNameA(h, 0, name, &n);
        CloseHandle(h);
      }
      char *base = strrchr(name, '\\');
      snprintf(out, cap, "PID %lu %s", row.dwOwningPid, base ? base + 1 : name);
      break;
    }
  }
  free(rows);
#else
  // Port is a validated integer. Never pass network data to a shell.
  char cmd[96];
  snprintf(cmd, sizeof cmd, "ss -H -ltnp 'sport = :%d' 2>/dev/null", port);
  FILE *p = popen(cmd, "r");
  if (p) {
    char row[1024];
    if (fgets(row, sizeof row, p)) {
      char *s = strstr(row, "users:");
      if (s)
        snprintf(out, cap, "%s", s);
    }
    pclose(p);
  }
#endif
  if (!*out)
    snprintf(out, cap, "owner unavailable");
}
static void listen_on(const char *ip, int port, char *out, size_t cap) {
  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1 || listener_count >= 8)
    fatal("bind config");
  SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
  if (s == INVALID_SOCKET)
    fatal("socket");
#ifdef _WIN32
  BOOL exclusive = TRUE;
  u_long on = 1;
  if (setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&exclusive,
                 sizeof exclusive) ||
      ioctlsocket(s, FIONBIO, &on))
    fatal("socket flags");
#else
  if (fcntl(s, F_SETFL, O_NONBLOCK) < 0)
    fatal("nonblocking");
#endif
  if (bind(s, (struct sockaddr *)&addr, sizeof addr) || listen(s, 32)) {
    closesocket(s);
    owner(port, out, cap);
    return;
  }
  listeners[listener_count++] = s;
  socklen_t len = sizeof addr;
  if (getsockname(s, (struct sockaddr *)&addr, &len))
    fatal("local port");
  snprintf(out, cap, "%d", ntohs(addr.sin_port));
}
#ifdef _WIN32
// Docker Desktop hides client addresses. Accept SSH here and hand each stream
// to Cowrie on loopback behind a PROXY v1 header naming the real peer.
#define RELAY_MAX 128
static SOCKET relay_socket = INVALID_SOCKET;
static u_short relay_backend;
// One slot per live session, holding the visitor's address. Zero is free.
// A single visitor cannot use them all.
#define RELAY_PER_SOURCE 8
static volatile LONG relay_source[RELAY_MAX];
typedef struct {
  SOCKET peer;
  int slot;
} Visitor;
static int send_all(SOCKET s, const char *p, int n) {
  while (n > 0) {
    int sent = send(s, p, n, 0);
    if (sent <= 0)
      return 0;
    p += sent;
    n -= sent;
  }
  return 1;
}
static DWORD WINAPI relay_session(void *arg) {
  Visitor v = *(Visitor *)arg;
  free(arg);
  SOCKET side[2] = {v.peer, socket(AF_INET, SOCK_STREAM, 0)};
  struct sockaddr_in from, to, backend = {0};
  int from_len = sizeof from, to_len = sizeof to;
  backend.sin_family = AF_INET;
  backend.sin_port = htons(relay_backend);
  backend.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  DWORD patience = 30000;
  char src[64], dst[64], buf[16384];
  if (side[1] == INVALID_SOCKET ||
      getpeername(side[0], (struct sockaddr *)&from, &from_len) ||
      getsockname(side[0], (struct sockaddr *)&to, &to_len) ||
      !inet_ntop(AF_INET, &from.sin_addr, src, sizeof src) ||
      !inet_ntop(AF_INET, &to.sin_addr, dst, sizeof dst) ||
      connect(side[1], (struct sockaddr *)&backend, sizeof backend))
    goto done;
  for (int i = 0; i < 2; i++)
    setsockopt(side[i], SOL_SOCKET, SO_SNDTIMEO, (char *)&patience,
               sizeof patience);
  int n = snprintf(buf, sizeof buf, "PROXY TCP4 %s %s %u %u\r\n", src, dst,
                   ntohs(from.sin_port), ntohs(to.sin_port));
  if (!send_all(side[1], buf, n))
    goto done;
  int open[2] = {1, 1};
  while (open[0] || open[1]) {
    fd_set ready;
    FD_ZERO(&ready);
    for (int i = 0; i < 2; i++)
      if (open[i])
        FD_SET(side[i], &ready);
    // Once the honeypot hangs up, the visitor gets five seconds to do the same.
    struct timeval idle = {open[1] ? 600 : 5, 0};
    if (select(0, &ready, NULL, NULL, &idle) <= 0)
      break;
    for (int i = 0; i < 2; i++) {
      if (!open[i] || !FD_ISSET(side[i], &ready))
        continue;
      n = recv(side[i], buf, sizeof buf, 0);
      if (n < 0 || (n > 0 && !send_all(side[!i], buf, n)))
        goto done;
      if (!n) {
        open[i] = 0;
        shutdown(side[!i], SD_SEND);
      }
    }
  }
done:
  closesocket(side[0]);
  if (side[1] != INVALID_SOCKET)
    closesocket(side[1]);
  InterlockedExchange(&relay_source[v.slot], 0);
  return 0;
}
static DWORD WINAPI relay_accept(void *arg) {
  for (;;) {
    struct sockaddr_in from = {0};
    int len = sizeof from;
    SOCKET peer = accept(relay_socket, (struct sockaddr *)&from, &len);
    if (peer == INVALID_SOCKET) {
      Sleep(100);
      continue;
    }
    // Only this thread claims slots. Sessions only release their own.
    LONG source = (LONG)from.sin_addr.s_addr;
    int slot = -1, same = 0;
    for (int i = 0; i < RELAY_MAX; i++) {
      LONG held = relay_source[i];
      if (!held)
        slot = i;
      else if (held == source)
        same++;
    }
    HANDLE t = NULL;
    Visitor *v = slot >= 0 && same < RELAY_PER_SOURCE ? malloc(sizeof *v) : NULL;
    if (v) {
      *v = (Visitor){peer, slot};
      InterlockedExchange(&relay_source[slot], source);
      t = CreateThread(NULL, 0, relay_session, v, 0, NULL);
    }
    if (t)
      CloseHandle(t);
    else {
      if (v)
        InterlockedExchange(&relay_source[slot], 0);
      free(v);
      closesocket(peer);
    }
  }
}
#endif
// Idempotent, so the caller can retry until the address exists and is free.
static void relay(const char *where, int backend, char *out, size_t cap) {
#ifdef _WIN32
  char ip[64];
  int port;
  struct sockaddr_in addr = {0};
  if (sscanf(where, "%63[0-9.]:%d", ip, &port) != 2 || port < 1 ||
      port > 65535 || backend < 1 || backend > 65535 ||
      inet_pton(AF_INET, ip, &addr.sin_addr) != 1)
    fatal("relay config");
  if (relay_socket == INVALID_SOCKET) {
    BOOL exclusive = TRUE;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET ||
        setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&exclusive,
                   sizeof exclusive))
      fatal("relay socket");
    if (bind(s, (struct sockaddr *)&addr, sizeof addr) || listen(s, 32)) {
      closesocket(s);
      owner(port, out, cap);
      return;
    }
    relay_backend = backend;
    relay_socket = s;
    HANDLE t = CreateThread(NULL, 0, relay_accept, NULL, 0, NULL);
    if (!t)
      fatal("relay thread");
    CloseHandle(t);
  }
  snprintf(out, cap, "%d", port);
#else
  // Docker Engine on Linux keeps client addresses. Publish the port directly.
  snprintf(out, cap, "relay is Windows only");
#endif
}
static void connect_test(int port) {
  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
  if (s == INVALID_SOCKET || connect(s, (struct sockaddr *)&addr, sizeof addr))
    fatal("loopback");
  closesocket(s);
}
static void accept_one(int index, char *out, size_t cap) {
  if (index < 0 || index >= listener_count)
    fatal("listener index");
  struct sockaddr_in addr;
  socklen_t len = sizeof addr;
  SOCKET peer = accept(listeners[index], (struct sockaddr *)&addr, &len);
  if (peer == INVALID_SOCKET) {
#ifdef _WIN32
    if (WSAGetLastError() != WSAEWOULDBLOCK &&
        WSAGetLastError() != WSAECONNRESET)
      fatal("accept");
#else
    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR &&
        errno != ECONNABORTED)
      fatal("accept");
#endif
    return;
  }
  closesocket(peer);
  inet_ntop(AF_INET, &addr.sin_addr, out, cap);
}
static void neighbours(char *out, size_t cap) {
  static size_t index;
#ifdef _WIN32
  static PMIB_IPNET_TABLE2 rows;
  if (!rows && GetIpNetTable2(AF_INET, &rows) != NO_ERROR) {
    snprintf(out, cap, "error");
    return;
  }
  while (index < rows->NumEntries) {
    MIB_IPNET_ROW2 r = rows->Table[index++];
    if (r.PhysicalAddressLength != 6 || r.State == NlnsUnreachable ||
        r.State == NlnsIncomplete || r.State == NlnsPermanent)
      continue;
    unsigned char *m = r.PhysicalAddress;
    char ip[64];
    if (!inet_ntop(AF_INET, &r.Address.Ipv4.sin_addr, ip, sizeof ip))
      continue;
    snprintf(out, cap, "%s %02X%02X%02X%02X%02X%02X", ip, m[0], m[1], m[2],
             m[3], m[4], m[5]);
    return;
  }
  FreeMibTable(rows);
  rows = NULL;
  index = 0;
#else
  static FILE *arp;
  if (!arp)
    arp = fopen("/proc/net/arp", "r");
  if (!arp) {
    snprintf(out, cap, "error");
    return;
  }
  char row[512], ip[64];
  unsigned flags, m[6];
  while (fgets(row, sizeof row, arp)) {
    if (sscanf(row, "%63s %*x %x %2x:%2x:%2x:%2x:%2x:%2x", ip, &flags, &m[0],
               &m[1], &m[2], &m[3], &m[4], &m[5]) == 8 &&
        (flags & 2) && !(flags & 4)) {
      snprintf(out, cap, "%s %02X%02X%02X%02X%02X%02X", ip, m[0], m[1], m[2],
               m[3], m[4], m[5]);
      return;
    }
  }
  fclose(arp);
  arp = NULL;
#endif
}
