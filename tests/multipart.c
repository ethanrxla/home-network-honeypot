// Offline transport stub. From the repository root on Linux:
// cc tests/multipart.c -lsqlite3 -o /tmp/hnh-multipart && /tmp/hnh-multipart
#include <assert.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static sqlite3 *db;
static void fatal(const char *reason) {
  fprintf(stderr, "%s\n", reason);
  abort();
}
static FILE *reader(const char *path) { return NULL; }
static int calls;
static void post(const char *url, const char *body, const char *mime, char *out,
                 size_t cap) {
  const char *prefix = "Content-Type: multipart/form-data; boundary=";
  assert(!strncmp(mime, prefix, strlen(prefix)));
  const char *boundary = mime + strlen(prefix);
  char expected[1024];
  snprintf(expected, sizeof expected,
           "--%s\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n"
           "Content-Type: application/json\r\n\r\n{}\r\n"
           "--%s\r\nContent-Disposition: form-data; name=\"files[0]\"; "
           "filename=\"session.txt\"\r\n"
           "Content-Type: text/plain; "
           "charset=utf-8\r\n\r\nhello\n@everyone\r\n--%s--\r\n",
           boundary, boundary, boundary);
  assert(!strcmp(body, expected));
  snprintf(out, cap, "%s", calls++ ? "ok" : "3\n");
}
#include "../replay.h"

int main(void) {
  assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
  execute("CREATE TABLE pending(id INTEGER PRIMARY KEY,message TEXT)", "");
  execute("INSERT INTO pending(message) VALUES(?)", "hello\n@everyone");
  char out[32];
  send_file("1", "mock", "{}", out, sizeof out);
  assert(!strcmp(out, "3\n"));
  send_file("1", "mock", "{}", out, sizeof out);
  assert(!strcmp(out, "ok") && calls == 2);
  assert(sqlite3_close(db) == SQLITE_OK);
  puts("PASS multipart request and retry");
}
