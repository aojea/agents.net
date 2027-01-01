/*
 * Generic LD_PRELOAD TLS keylogger for any dynamically linked OpenSSL 1.1.1 / 3.x
 * ELF binary (openssl s_client, curl, python3, git, custom C/C++ clients).
 *
 * No root, no eBPF, no MITM certificate changes, and no struct offsets required.
 * Intercepts SSL_CTX_new via RTLD_NEXT and registers OpenSSL's public
 * SSL_CTX_set_keylog_callback API to append NSS Key Log lines to SSLKEYLOGFILE.
 *
 * Build (no libssl-dev headers needed):
 *   cc -shared -fPIC -O2 -Wall -Wextra -o /tmp/openssl_keylog_preload.so \
 *     probes/tls-inspection/openssl_keylog_preload.c -ldl
 *
 * Use:
 *   LD_PRELOAD=/tmp/openssl_keylog_preload.so SSLKEYLOGFILE=/tmp/tls.keys \
 *     openssl s_client -connect example.com:443 </dev/null
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef void (*keylog_cb_t)(const void *ssl, const char *line);
typedef void *(*ssl_ctx_new_fn)(const void *method);
typedef void *(*ssl_ctx_new_ex_fn)(void *libctx, const char *propq, const void *method);
typedef void (*ssl_ctx_set_keylog_cb_fn)(void *ctx, keylog_cb_t cb);

static void write_all(int fd, const char *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if (n <= 0) {
      return;
    }
    off += (size_t)n;
  }
}

static void keylog_callback(const void *ssl, const char *line) {
  (void)ssl;
  if (line == NULL) {
    return;
  }
  const char *path = getenv("SSLKEYLOGFILE");
  if (path == NULL || path[0] == '\0') {
    return;
  }
  int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  if (fd < 0) {
    return;
  }
  size_t len = strlen(line);
  if (len < 1020) {
    char buf[1024];
    memcpy(buf, line, len);
    buf[len] = '\n';
    write_all(fd, buf, len + 1);
  } else {
    write_all(fd, line, len);
    write_all(fd, "\n", 1);
  }
  close(fd);
}

static void attach_keylog_cb(void *ctx) {
  if (ctx == NULL) {
    return;
  }
  ssl_ctx_set_keylog_cb_fn set_cb =
      (ssl_ctx_set_keylog_cb_fn)dlsym(RTLD_NEXT, "SSL_CTX_set_keylog_callback");
  if (set_cb != NULL) {
    set_cb(ctx, keylog_callback);
  }
}

void *SSL_CTX_new(const void *method) {
  ssl_ctx_new_fn real_new = (ssl_ctx_new_fn)dlsym(RTLD_NEXT, "SSL_CTX_new");
  if (real_new == NULL) {
    return NULL;
  }
  void *ctx = real_new(method);
  attach_keylog_cb(ctx);
  return ctx;
}

void *SSL_CTX_new_ex(void *libctx, const char *propq, const void *method) {
  ssl_ctx_new_ex_fn real_new_ex =
      (ssl_ctx_new_ex_fn)dlsym(RTLD_NEXT, "SSL_CTX_new_ex");
  if (real_new_ex == NULL) {
    return NULL;
  }
  void *ctx = real_new_ex(libctx, propq, method);
  attach_keylog_cb(ctx);
  return ctx;
}
