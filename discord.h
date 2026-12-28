// POST only to Discord. No redirects, response logging or URL-bearing errors.
typedef struct {
  char delay[64], body[4096];
  size_t used;
} Reply;
#ifndef _WIN32
static size_t header(char *p, size_t size, size_t count, void *ctx) {
  Reply *r = ctx;
  size_t n = size * count;
  if (n > 12 && n - 12 < sizeof r->delay &&
      !strncasecmp(p, "Retry-After:", 12)) {
    memcpy(r->delay, p + 12, n - 12);
    r->delay[n - 12] = 0;
    r->delay[strcspn(r->delay, "\r\n")] = 0;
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
#endif
static void post(const char *url, const char *payload, char *out, size_t cap) {
  Reply reply = {0};
  long status = 0;
#ifdef _WIN32
  HINTERNET session = WinHttpOpen(L"hnh/1", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL,
                                  NULL, 0),
            conn = NULL, req = NULL;
  WCHAR path[2048], delay[64];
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
  DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
  if (!req ||
      !WinHttpSetOption(req, WINHTTP_OPTION_REDIRECT_POLICY, &policy,
                        sizeof policy) ||
      !WinHttpSendRequest(req, L"Content-Type: application/json\r\n", -1L,
                          (void *)payload, (DWORD)strlen(payload),
                          (DWORD)strlen(payload), 0) ||
      !WinHttpReceiveResponse(req, NULL) ||
      !WinHttpQueryHeaders(
          req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL,
          &code, &bytes, NULL))
    goto done;
  status = code;
  if (code == 429) {
    bytes = sizeof delay;
    if (WinHttpQueryHeaders(req, WINHTTP_QUERY_CUSTOM, L"Retry-After", delay,
                            &bytes, NULL))
      WideCharToMultiByte(CP_UTF8, 0, delay, -1, reply.delay,
                          sizeof reply.delay, NULL, NULL);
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
      curl_slist_append(NULL, "Content-Type: application/json");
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
  if (status >= 200 && status < 300)
    snprintf(out, cap, "ok");
  else if (status == 429)
    snprintf(out, cap, "%s\n%s", reply.delay, reply.body);
}
