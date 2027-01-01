// Cowrie ttylog: six little-endian words followed by a length-delimited body.
static char tty_dir[768];

static sqlite3_stmt *bound(const char *statement, const char *key) {
  sqlite3_stmt *s;
  if (sqlite3_prepare_v2(db, statement, -1, &s, NULL) != SQLITE_OK ||
      (sqlite3_bind_parameter_count(s) &&
       sqlite3_bind_text(s, 1, key, -1, SQLITE_TRANSIENT) != SQLITE_OK))
    fatal("replay query");
  return s;
}

static void execute(const char *statement, const char *key) {
  sqlite3_stmt *s = bound(statement, key);
  if (sqlite3_step(s) != SQLITE_DONE || sqlite3_finalize(s) != SQLITE_OK)
    fatal("replay write");
}

// Blood logs UTC RFC3339. Missing timestamps sort before recorded output.
static int64_t micros(const char *stamp) {
  struct tm t = {0};
  int n = 0;
  if (sscanf(stamp, "%4d-%2d-%2dT%2d:%2d:%2d%n", &t.tm_year, &t.tm_mon,
             &t.tm_mday, &t.tm_hour, &t.tm_min, &t.tm_sec, &n) != 6)
    return 0;
  t.tm_year -= 1900;
  t.tm_mon--;
  int fraction = 0;
  if (stamp[n] == '.') {
    n++;
    for (int i = 0; i < 6; i++) {
      fraction *= 10;
      if (stamp[n] >= '0' && stamp[n] <= '9')
        fraction += stamp[n++] - '0';
    }
  }
#ifdef _WIN32
  return _mkgmtime64(&t) * 1000000LL + fraction;
#else
  return timegm(&t) * 1000000LL + fraction;
#endif
}

static void remember(const char *session, char *record) {
  char *input = strchr(record, '\n');
  if (!input)
    return;
  *input++ = 0;
  sqlite3_stmt *s = bound("INSERT INTO commands VALUES(?,?,?)", session);
  if (sqlite3_bind_int64(s, 2, micros(record)) != SQLITE_OK ||
      sqlite3_bind_text(s, 3, input, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_step(s) != SQLITE_DONE || sqlite3_finalize(s) != SQLITE_OK)
    fatal("remember command");
}

static FILE *recording_file(const char *name) {
  size_t n = strspn(
      name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-");
  if (!n || n > 80 || strcmp(name + n, ".tty"))
    return NULL;
  char path[1024];
  snprintf(path, sizeof path, "%s/%s", tty_dir, name);
#ifdef _WIN32
  if ((n == 3 && (!_strnicmp(name, "CON", 3) || !_strnicmp(name, "AUX", 3) ||
                  !_strnicmp(name, "NUL", 3) || !_strnicmp(name, "PRN", 3))) ||
      (n == 4 && (!_strnicmp(name, "COM", 3) || !_strnicmp(name, "LPT", 3)) &&
       name[3] >= '0' && name[3] <= '9'))
    return NULL;
  // Open the entry itself, never a junction, symlink or DOS device.
  HANDLE h =
      CreateFileA(path, GENERIC_READ,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                  OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return NULL;
  BY_HANDLE_FILE_INFORMATION info;
  if (GetFileType(h) != FILE_TYPE_DISK ||
      !GetFileInformationByHandle(h, &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
    CloseHandle(h);
    return NULL;
  }
  int fd = _open_osfhandle((intptr_t)h, _O_BINARY);
  if (fd < 0) {
    CloseHandle(h);
    return NULL;
  }
  FILE *f = _fdopen(fd, "rb");
  if (!f)
    _close(fd);
  return f;
#else
  return reader(path);
#endif
}

// Each part is an independent outbox row. Keep enough space for the largest
// escaped character and stay comfortably below the upload ceiling.
#define PART_BYTES (7 * 1024 * 1024)
typedef struct {
  char title[256];
  char *text;
  size_t used;
  int part;
} Transcript;

static void flush_part(Transcript *r) {
  r->text[r->used] = 0;
  execute("INSERT INTO pending(kind,message) VALUES('SSH',?)", r->text);
  execute("INSERT INTO solo VALUES(last_insert_rowid())", "");
  r->used = 0;
}

static void start_part(Transcript *r) {
  if (!r->used)
    r->used = snprintf(r->text, 512, "%s (part %d)\n| ", r->title, ++r->part);
}

// Never put invalid UTF-8, terminal controls or a closing code fence in a post.
// Escape malformed bytes individually so even a damaged recording is readable.
static void append_text(Transcript *r, const char *p, size_t n) {
  const unsigned char *u = (const unsigned char *)p;
  while (n) {
    if (r->used >= PART_BYTES)
      flush_part(r);
    start_part(r);
    unsigned c = u[0];
    size_t width = 1;
    if (c >= 128) {
      width = c < 194 ? 0 : c < 224 ? 2 : c < 240 ? 3 : c <= 244 ? 4 : 0;
      if (width > n)
        width = 0;
      for (size_t i = 1; i < width; i++)
        if ((u[i] & 192) != 128)
          width = 0;
      if (width && ((c == 224 && u[1] < 160) || (c == 237 && u[1] >= 160) ||
                    (c == 240 && u[1] < 144) || (c == 244 && u[1] >= 144)))
        width = 0;
      // Unicode line separators and bidi overrides can disguise a forged row.
      if (width == 3 && c == 226 &&
          ((u[1] == 128 && u[2] >= 168 && u[2] <= 174) ||
           (u[1] == 129 && u[2] >= 166 && u[2] <= 169)))
        width = 0;
    }
    if (c == '\n') {
      memcpy(r->text + r->used, "\n| ", 3);
      r->used += 3;
    } else if (!width || (c < 32 && c != '\t') || c == 127 || c == 96) {
      r->used += snprintf(r->text + r->used, 5, "\\x%02x", c);
      width = 1;
    } else {
      memcpy(r->text + r->used, u, width);
      r->used += width;
    }
    n -= width;
    u += width;
  }
}

static void append_string(Transcript *r, const char *s) {
  append_text(r, s, strlen(s));
}

static uint32_t little(const unsigned char *p) {
  return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}

// A PTY echoes the completed line before its command event. Consume each
// echo at most once. A later answer that happens to match is not an echo.
static void commands_until(Transcript *r, sqlite3_stmt *s, int *rc,
                           int64_t until, size_t *echo) {
  while (*rc == SQLITE_ROW && sqlite3_column_int64(s, 0) <= until) {
    const char *cmd = (const char *)sqlite3_column_text(s, 1);
    size_t n = strlen(cmd);
    if (!*echo || n > *echo || r->used < n + 3 ||
        (n < *echo && r->text[r->used - 4 - n] != ' ') ||
        memcmp(r->text + r->used - 3 - n, cmd, n)) {
      if (r->used && (r->used < 3 || memcmp(r->text + r->used - 3, "\n| ", 3)))
        append_string(r, "\n");
      append_string(r, "$ ");
      append_string(r, cmd);
      append_string(r, "\n");
    }
    *echo = 0;
    *rc = sqlite3_step(s);
  }
}

static void replay(const char *session, char *meta) {
  char *name = strchr(meta, '\n');
  if (!name)
    return;
  *name++ = 0;
  Transcript r = {0};
  r.text = malloc(PART_BYTES + 16);
  if (!r.text)
    fatal("transcript allocation");
  snprintf(r.title, sizeof r.title, "SSH %s replay session=%s", meta, session);
  sqlite3_stmt *s = bound(
      "SELECT stamp,input FROM commands WHERE session=? ORDER BY stamp,rowid",
      session);
  int rc = sqlite3_step(s);
  FILE *f = recording_file(name);
  size_t echo = 0;
  const char *problem = f ? NULL : "[recording unavailable]";
  unsigned char h[24];
  char buf[16384 + 4];
  while (f) {
    size_t got = fread(h, 1, sizeof h, f);
    if (!got && feof(f))
      break;
    if (got != sizeof h) {
      problem = "[incomplete recording header]";
      break;
    }
    uint32_t op = little(h), left = little(h + 8);
    if (op == 3) {
      commands_until(&r, s, &rc, little(h + 16) * 1000000LL + little(h + 20),
                     &echo);
      echo = 0;
    }
    start_part(&r);
    size_t start = r.used;
    int part = r.part;
    while (left) {
      size_t n = fread(buf, 1, left > 16384 ? 16384 : left, f);
      if (!n) {
        problem = "[incomplete recording body]";
        break;
      }
      left -= n;
      if (op != 3)
        continue;
      // Finish a code point or CRLF straddling the read boundary.
      while (left && n < sizeof buf &&
             (buf[n - 1] == '\r' || (unsigned char)buf[n - 1] >= 128)) {
        int c = fgetc(f);
        if (c == EOF)
          break;
        if ((c & 192) != 128 && c != '\n') {
          ungetc(c, f);
          break;
        }
        buf[n++] = (char)c;
        left--;
      }
      size_t begin = 0;
      for (size_t i = 0; i + 1 < n; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n') {
          append_text(&r, buf + begin, i - begin);
          begin = i + 1;
        }
      }
      append_text(&r, buf + begin, n - begin);
    }
    if (problem)
      break;
    if (op == 3 && part == r.part && r.used >= start + 3 &&
        !memcmp(r.text + r.used - 3, "\n| ", 3))
      echo = r.used - start - 3;
  }
  if (f)
    fclose(f);
  commands_until(&r, s, &rc, INT64_MAX, &echo);
  if (rc != SQLITE_DONE || sqlite3_finalize(s) != SQLITE_OK)
    fatal("command read");
  if (problem) {
    append_string(&r, "\n");
    append_string(&r, problem);
  }
  if (!r.used)
    append_string(&r, "[empty recording]");
  flush_part(&r);
  free(r.text);
  execute("DELETE FROM commands WHERE session=?", session);
}

// Keep large bodies out of the fixed-size SQL result buffer in Blood.
static void send_file(const char *id, const char *url, const char *json,
                      char *out, size_t cap) {
  sqlite3_stmt *s = bound("SELECT message FROM pending WHERE id=?", id);
  if (sqlite3_step(s) != SQLITE_ROW)
    fatal("attachment read");
  const char *text = (const char *)sqlite3_column_text(s, 0);
  if (!url) {
    printf("DRY_RUN attachment %s\n", text);
    fflush(stdout);
  } else {
    char boundary[64], mime[160];
    do {
      unsigned char random[16];
      sqlite3_randomness(sizeof random, random);
      for (size_t i = 0; i < sizeof random; i++)
        snprintf(boundary + i * 2, 3, "%02x", random[i]);
    } while (strstr(text, boundary) || strstr(json, boundary));
    snprintf(mime, sizeof mime,
             "Content-Type: multipart/form-data; boundary=%s", boundary);
    size_t len = strlen(json) + strlen(text) + 512;
    char *body = malloc(len);
    if (!body)
      fatal("attachment allocation");
    int n = snprintf(
        body, len,
        "--%s\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n"
        "Content-Type: application/json\r\n\r\n%s\r\n"
        "--%s\r\nContent-Disposition: form-data; name=\"files[0]\"; "
        "filename=\"session.txt\"\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n--%s--\r\n",
        boundary, json, boundary, text, boundary);
    if (n < 0 || (size_t)n >= len)
      fatal("multipart size");
    post(url, body, mime, out, cap);
    free(body);
  }
  if (sqlite3_finalize(s) != SQLITE_OK)
    fatal("attachment finalize");
}
