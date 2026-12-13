// SPDX-License-Identifier: GPL-3.0-or-later

// Caller-authenticated client helper staged as Sileo.app/giveMeRoot.
// Verifies that its parent process is the sibling Sileo executable in the same
// Sileo.app bundle, then forwards the requested package-management command to
// the root idroid-installd service over /private/var/idroid/pkgd.sock.
#include <errno.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

static const char kPkgSock[] = "/private/var/idroid/pkgd.sock";
static const uint32_t kPkgMagic = 0x4944504Bu;  // "IDPK"
static const uint32_t kMaxArgs = 256u;
static const uint32_t kMaxArgLen = 16384u;

static int write_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    p += (size_t)n;
    len -= (size_t)n;
  }
  return 0;
}

static int read_all(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  while (len > 0) {
    ssize_t n = read(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    p += (size_t)n;
    len -= (size_t)n;
  }
  return 0;
}

static int verify_parent_is_sileo(void) {
  char self_raw[PATH_MAX];
  uint32_t sz = (uint32_t)sizeof self_raw;
  if (_NSGetExecutablePath(self_raw, &sz) != 0) return 0;

  char self_real[PATH_MAX];
  if (!realpath(self_raw, self_real)) return 0;

  const char *slash = strrchr(self_real, '/');
  if (!slash || strcmp(slash + 1, "giveMeRoot") != 0) return 0;

  size_t dir_len = (size_t)(slash - self_real);
  static const char kAppSuffix[] = "/Sileo.app";
  size_t suffix_len = sizeof(kAppSuffix) - 1;
  if (dir_len < suffix_len || memcmp(self_real + dir_len - suffix_len, kAppSuffix, suffix_len) != 0)
    return 0;

  char parent_raw[PATH_MAX];
  if (proc_pidpath(getppid(), parent_raw, (uint32_t)sizeof parent_raw) <= 0) return 0;

  char parent_real[PATH_MAX];
  if (!realpath(parent_raw, parent_real)) return 0;

  char expected_parent[PATH_MAX];
  if (dir_len + 7 >= sizeof expected_parent) return 0;
  memcpy(expected_parent, self_real, dir_len);
  memcpy(expected_parent + dir_len, "/Sileo", 7);

  return strcmp(parent_real, expected_parent) == 0;
}

int main(int argc, char **argv) {
  if (!verify_parent_is_sileo()) {
    fprintf(stderr, "idroid-pkgclient: unauthorized caller\n");
    return 1;
  }
  if (argc < 2 || (uint32_t)(argc - 1) > kMaxArgs) {
    fprintf(stderr, "idroid-pkgclient: invalid arguments\n");
    return 1;
  }

  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    perror("idroid-pkgclient: socket");
    return 1;
  }

  struct sockaddr_un addr;
  memset(&addr, 0, sizeof addr);
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof addr.sun_path, "%s", kPkgSock);
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
    perror("idroid-pkgclient: connect");
    close(fd);
    return 1;
  }

  uint32_t header[2] = {kPkgMagic, (uint32_t)(argc - 1)};
  if (write_all(fd, header, sizeof header) != 0) {
    close(fd);
    return 1;
  }
  for (int i = 1; i < argc; ++i) {
    size_t len = strlen(argv[i]);
    if (len > kMaxArgLen) {
      fprintf(stderr, "idroid-pkgclient: argument too long\n");
      close(fd);
      return 1;
    }
    uint32_t n = (uint32_t)len;
    if (write_all(fd, &n, sizeof n) != 0 || (n > 0 && write_all(fd, argv[i], n) != 0)) {
      close(fd);
      return 1;
    }
  }
  shutdown(fd, SHUT_WR);

  int exit_code = 1;
  uint8_t buf[4096];
  for (;;) {
    uint8_t frame[5];
    if (read_all(fd, frame, sizeof frame) != 0) break;
    uint8_t tag = frame[0];
    uint32_t len = 0;
    memcpy(&len, frame + 1, sizeof len);
    if (tag == 'X') {
      if (len == sizeof(int32_t)) {
        int32_t st = 1;
        if (read_all(fd, &st, sizeof st) == 0) exit_code = (int)st;
      }
      break;
    }
    int out_fd = (tag == 'O') ? STDOUT_FILENO : STDERR_FILENO;
    uint32_t rem = len;
    while (rem > 0) {
      uint32_t chunk = rem > sizeof buf ? (uint32_t)sizeof buf : rem;
      if (read_all(fd, buf, chunk) != 0) {
        close(fd);
        return exit_code;
      }
      (void)write_all(out_fd, buf, chunk);
      rem -= chunk;
    }
  }

  close(fd);
  return exit_code;
}
