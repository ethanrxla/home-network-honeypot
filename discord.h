// POST only to Discord. No redirects, response logging or URL-bearing errors.
typedef struct {
  char delay[64], remaining[64], reset[64], body[4096];
  size_t used;
} Reply;
#ifndef _WIN32
static size_t header(char *p, size_t size, size_t count, void *ctx) {
  Reply *r = ctx;
  size_t n = size * count;
  struct {
    const char *name;
    char *out;
  } want[] = {{"Retry-After:", r->delay},
              {"X-RateLimit-Remaining:", r->remaining},
              {"X-RateLimit-Reset-After:", r->reset}};
  for (int i = 0; i < 3; i++) {
    size_t k = strlen(want[i].name);
    if (n > k && n - k < sizeof r->delay && !strncasecmp(p, want[i].name, k)) {
      memcpy(want[i].out, p + k, n - k);
      want[i].out[n - k] = 0;
      want[i].out[strcspn(want[i].out, "\r\n")] = 0;
    }
  }
  return n;
}
static size_t receive(char *p, size_t size, size_t count, void *ctx) {
  Reply *r = ctx;
  size_t n = size * count;
  if (n >= sizeof r->body - r->used)
    return 0;
  memcpy(r->body + r->used, p, n);
  r->used += n;
  return n;
}
#else
static void field(HINTERNET req, LPCWSTR name, char *out, int cap) {
  WCHAR value[64];
  DWORD bytes = sizeof value;
  if (WinHttpQueryHeaders(req, WINHTTP_QUERY_CUSTOM, name, value, &bytes, NULL))
    WideCharToMultiByte(CP_UTF8, 0, value, -1, out, cap, NULL, NULL);
}
#endif
static void post(const char *url, const char *payload, const char *content_type, char *out, size_t cap) {
  Reply reply = {0};
  long status = 0;
#ifdef _WIN32
  HINTERNET session = WinHttpOpen(L"hnh/1", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL,
                                  NULL, 0),
            conn = NULL, req = NULL;
  WCHAR path[2048];
  DWORD bytes = sizeof(DWORD), code = 0;
  if (!session || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, url + 19,
                                       -1, path, 2048))
    goto done;
  if (!WinHttpSetTimeouts(session, 8000, 8000, 8000, 8000))
    goto done;
  conn = WinHttpConnect(session, L"discord.com", 443, 0);
  if (!conn)
    goto done;
  req = WinHttpOpenRequest(conn, L"POST", path, NULL, NULL, NULL,
                           WINHTTP_FLAG_SECURE);
  WCHAR mime[160];
  if (!MultiByteToWideChar(CP_UTF8, 0, content_type, -1, mime, 160))
    goto done;
  DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
  if (!req ||
      !WinHttpSetOption(req, WINHTTP_OPTION_REDIRECT_POLICY, &policy,
                        sizeof policy) ||
      !WinHttpSendRequest(req, mime, -1L,
                          (void *)payload, (DWORD)strlen(payload),
                          (DWORD)strlen(payload), 0) ||
      !WinHttpReceiveResponse(req, NULL) ||
      !WinHttpQueryHeaders(
          req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL,
          &code, &bytes, NULL))
    goto done;
  status = code;
  field(req, L"Retry-After", reply.delay, sizeof reply.delay);
  field(req, L"X-RateLimit-Remaining", reply.remaining, sizeof reply.remaining);
  field(req, L"X-RateLimit-Reset-After", reply.reset, sizeof reply.reset);
  if (code == 429) {
    while (reply.used < sizeof reply.body - 1 &&
           WinHttpReadData(req, reply.body + reply.used,
                           (DWORD)(sizeof reply.body - 1 - reply.used),
                           &bytes) &&
           bytes)
      reply.used += bytes;
  }
done:
  if (req)
    WinHttpCloseHandle(req);
  if (conn)
    WinHttpCloseHandle(conn);
  if (session)
    WinHttpCloseHandle(session);
#else
  CURL *curl = curl_easy_init();
  if (!curl)
    return;
  struct curl_slist *headers =
      curl_slist_append(NULL, content_type);
  curl_easy_setopt(curl, CURLOPT_URL, url);
  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload);
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 8L);
  curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header);
  curl_easy_setopt(curl, CURLOPT_HEADERDATA, &reply);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receive);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
  if (curl_easy_perform(curl) == CURLE_OK)
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
  curl_slist_free_all(headers);
  curl_easy_cleanup(curl);
#endif
  if (status >= 200 && status < 300) {
    // No posts left for now: say how many seconds until Discord allows more.
    int spent = *reply.remaining && !atoi(reply.remaining);
    snprintf(out, cap, "ok %s", spent ? reply.reset : "");
  }
  else if (status == 400 || status == 413)
    // Discord will never accept this content. Other failures are retried.
    snprintf(out, cap, "rejected %ld", status);
  else if (status == 429)
    snprintf(out, cap, "%s\n%s", reply.delay, reply.body);
}
