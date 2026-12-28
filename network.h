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
