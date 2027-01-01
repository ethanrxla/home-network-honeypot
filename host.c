// Single-threaded OS adapters. All returned bytes are copied into caller
// storage.
#define _FILE_OFFSET_BITS 64
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <signal.h>
#include <sys/stat.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <winhttp.h>
#include <winsqlite/winsqlite3.h>
#include <io.h>
#include <fcntl.h>
#include <share.h>
#define fseeko _fseeki64
#define ftello _ftelli64
#else
#include <sqlite3.h>
#include <curl/curl.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
typedef int SOCKET;
#define INVALID_SOCKET (-1)
#define closesocket close
#endif

static sqlite3 *db;
static volatile sig_atomic_t stopped;
static void stop(int sig) { stopped = 1; }
static void fatal(const char *what) {
  fprintf(stderr, "hnh: %s failed\n", what);
  exit(1); // sqlite rolls back uncommitted cursor and events together
}
static void query(const char *sql, const char *value, char *out, size_t cap) {
  sqlite3_stmt *s;
  if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK)
    fatal("prepare");
  if (sqlite3_bind_parameter_count(s) &&
      sqlite3_bind_text(s, 1, value, -1, SQLITE_TRANSIENT) != SQLITE_OK)
    fatal("bind");
  int rc = sqlite3_step(s);
  if (rc == SQLITE_ROW) {
    const unsigned char *text = sqlite3_column_text(s, 0);
    if (text && snprintf(out, cap, "%s", text) >= (int)cap)
      fatal("row size");
  } else if (rc != SQLITE_DONE)
    fatal("state write");
  if (sqlite3_finalize(s) != SQLITE_OK)
    fatal("finalize");
}

static FILE *logfile;
static uint64_t identity(FILE *f) {
#ifdef _WIN32
  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle((HANDLE)_get_osfhandle(_fileno(f)), &info))
    fatal("file id");
  return ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
#else
  struct stat st;
  if (fstat(fileno(f), &st))
    fatal("file id");
  return st.st_ino;
#endif
}
static FILE *reader(const char *path) {
#ifdef _WIN32
  HANDLE h = CreateFileA(path, GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return NULL;
  int fd = _open_osfhandle((intptr_t)h, _O_BINARY);
  if (fd < 0)
    fatal("open log");
  return _fdopen(fd, "rb");
#else
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0)
    return NULL;
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
    close(fd);
    return NULL;
  }
  return fdopen(fd, "rb");
#endif
}
typedef struct {
  uint64_t id;
  long long stamp;
  char path[1024];
} Rotation;
static int by_time(const void *a, const void *b) {
  const Rotation *x = a, *y = b;
  return x->stamp != y->stamp ? (x->stamp > y->stamp ? 1 : -1)
                              : strcmp(x->path, y->path);
}
// Reopen one retained successor at a time. Cursor always identifies an open
// file.
static FILE *successor(const char *dir, uint64_t id, int same) {
  Rotation *list = NULL;
  size_t n = 0;
#ifdef _WIN32
  char glob[1024];
  snprintf(glob, sizeof glob, "%s/cowrie.json.*", dir);
  WIN32_FIND_DATAA d;
  HANDLE handle = FindFirstFileA(glob, &d);
  if (handle != INVALID_HANDLE_VALUE)
    do {
      const char *name = d.cFileName;
      if (d.dwFileAttributes &
          (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
        continue;
#else
  DIR *handle = opendir(dir);
  struct dirent *d;
  while (handle && (d = readdir(handle))) {
    const char *name = d->d_name;
#endif
      if (strncmp(name, "cowrie.json.", 12) || strstr(name, ".gz"))
        continue;
      Rotation item;
      if (snprintf(item.path, sizeof item.path, "%s/%s", dir, name) >=
          (int)sizeof item.path)
        continue;
      FILE *f = reader(item.path);
      if (!f)
        continue;
      item.id = identity(f);
      fclose(f);
#ifdef _WIN32
      item.stamp = ((long long)d.ftLastWriteTime.dwHighDateTime << 32) |
                   d.ftLastWriteTime.dwLowDateTime;
#else
    struct stat st;
    if (stat(item.path, &st))
      continue;
    item.stamp = st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
#endif
      list = realloc(list, (n + 1) * sizeof *list);
      if (!list)
        fatal("rotation allocation");
      list[n++] = item;
#ifdef _WIN32
    } while (FindNextFileA(handle, &d));
  if (handle != INVALID_HANDLE_VALUE)
    FindClose(handle);
#else
  }
  if (handle)
    closedir(handle);
#endif
  if (n)
    qsort(list, n, sizeof *list, by_time);
  FILE *next = NULL;
  for (size_t i = 0; i < n; i++)
    if (list[i].id == id) {
      if (same || i + 1 < n)
        next = reader(list[same ? i : i + 1].path);
      break;
    }
  free(list);
  return next;
}
static uint64_t file_id;
static long long offset;
static int partial;
static long long partial_end; // file size when the unfinished line was read
static void follow(const char *dir, const char *saved, char *out, size_t cap) {
  char path[1024];
  snprintf(path, sizeof path, "%s/cowrie.json", dir);
  FILE *current = reader(path);
  if (!current)
    return;
  if (!logfile) {
    unsigned long long id = 0;
    sscanf(saved, "%llu %lld", &id, &offset);
    if (id && id != identity(current)) {
      // Locate the persisted inode before processing any successors.
      logfile = successor(dir, id, 1);
    }
    if (!logfile) {
      logfile = current;
      current = NULL;
    }
    file_id = identity(logfile);
    if (id != file_id)
      offset = 0;
  }
  if (fseeko(logfile, 0, SEEK_END))
    fatal("log seek");
  if (ftello(logfile) < offset)
    offset = 0;
  if (current && file_id != identity(current) &&
      // Leave an unfinished last line behind only if the file has not grown.
      (ftello(logfile) == offset ||
       (partial && ftello(logfile) == partial_end))) {
    fclose(logfile);
    logfile = successor(dir, file_id, 0);
    if (!logfile) {
      logfile = current;
      current = NULL;
    }
    file_id = identity(logfile);
    offset = 0;
  }
  if (current)
    fclose(current);
  if (fseeko(logfile, offset, SEEK_SET))
    fatal("cursor");
  snprintf(out, cap, "ok");
}
static void line(char *out, size_t cap) {
  size_t n = 0;
  partial = 0;
  int c;
  while ((c = fgetc(logfile)) != EOF && c != '\n') {
    if (n + 1 < cap)
      out[n++] = c ? c : ' ';
  }
  if (ferror(logfile))
    fatal("read log");
  if (c == EOF) {
    partial = n != 0;
    partial_end = ftello(logfile);
    out[0] = 0;
    return;
  }
  offset = ftello(logfile);
  if (!n)
    out[n++] = ' ';
  out[n] = 0;
}

#include "network.h"
#include "discord.h"
#include "replay.h"
static char *copy(const unsigned char *p, size_t n) {
  char *s = malloc(n + 1);
  if (!s)
    fatal("allocation");
  if (n)
    memcpy(s, p, n);
  s[n] = 0;
  return s;
}
uint64_t hnh_request(const unsigned char *op, size_t no, const unsigned char *a,
                     size_t na, const unsigned char *b, size_t nb, char *out,
                     size_t cap) {
  char *key = copy(op, no), *x = copy(a, na), *y = copy(b, nb);
  out[0] = 0;
#define IS(k) (!strcmp(key, k))
  if (IS("init")) {
#ifdef _WIN32
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w))
      fatal("winsock");
#else
    umask(0077);
#endif
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    snprintf(tty_dir, sizeof tty_dir, "%s", y);
    if (*x) {
      if (sqlite3_open(x, &db) != SQLITE_OK)
        fatal("database open");
      query("PRAGMA locking_mode=EXCLUSIVE", "", out, cap);
    }
  } else if (IS("sql"))
    query(x, y, out, cap);
  else if (IS("fixture")) {
    logfile = tmpfile();
    if (!logfile || fputs(x, logfile) < 0)
      fatal("fixture");
    rewind(logfile);
  } else if (IS("open")) {
    if (!*x && logfile)
      snprintf(out, cap, "ok");
    else
      follow(x, y, out, cap);
  } else if (IS("line"))
    line(out, cap);
  else if (IS("cursor"))
    snprintf(out, cap, "%llu %lld", (unsigned long long)file_id, offset);
  else if (IS("listen"))
    listen_on(x, atoi(y), out, cap);
  else if (IS("relay"))
    relay(x, atoi(y), out, cap);
  else if (IS("connect"))
    connect_test(atoi(x));
  else if (IS("accept"))
    accept_one(atoi(x), out, cap);
  else if (IS("neighbor"))
    neighbours(out, cap);
  else if (IS("post"))
    post(x, y, "Content-Type: application/json", out, cap);
  else if (IS("remember"))
    remember(x, y);
  else if (IS("replay"))
    replay(x, y);
  else if (IS("dry-file") || !strncmp(key, "file:", 5))
    send_file(IS("dry-file") ? x : key + 5, IS("dry-file") ? NULL : x, y, out, cap);
  else if (IS("now"))
    snprintf(out, cap, "%lld", (long long)time(NULL));
  else if (IS("stop"))
    snprintf(out, cap, "%d", stopped != 0);
  else if (IS("health")) {
    char path[1024];
    snprintf(path, sizeof path, "%s/.health", x);
    struct stat st;
    if (!stat(path, &st)) {
      FILE *f = fopen(path, "rb");
      if (f) {
        char boot[64];
        int ok;
        if (fscanf(f, "%63s %d", boot, &ok) == 2)
          snprintf(out, cap, "%s %d", boot,
                   ok == 1 && time(NULL) - st.st_mtime < 60);
        fclose(f);
      }
    }
  } else if (IS("close")) {
    if (logfile)
      fclose(logfile);
    if (db)
      sqlite3_close(db);
    for (int i = 0; i < listener_count; i++)
      closesocket(listeners[i]);
#ifdef _WIN32
    WSACleanup();
#endif
  } else
    fatal("unknown operation");
  free(key);
  free(x);
  free(y);
  return strlen(out);
}
