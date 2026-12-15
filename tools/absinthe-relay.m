// SPDX-License-Identifier: GPL-3.0-or-later

// Lightweight macOS Absinthe signing relay for iDroid.
//
// Runs on any macOS host (physical Mac or x86_64 macOS VM) and exposes
// AppleAccount.framework's native AAAbsintheSigner over local HTTP so iDroid's
// idroid-anisette.dylib can obtain valid X-Mme-Nas-Qualify signatures for
// iCloud sign-in without hardware-fused A15/M2 GID keys on Android.
//
// Build on macOS:
//   clang -O2 -fobjc-arc -framework Foundation tools/absinthe-relay.m -o absinthe-relay
// Run:
//   ./absinthe-relay [--host 127.0.0.1] [--port 18741]

#import <Foundation/Foundation.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <netinet/in.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <signal.h>
#import <sys/socket.h>
#import <unistd.h>

static id gSigner = nil;
static SEL gSignSel = NULL;

static void sendAll(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      return;
    }
    p += n;
    len -= (size_t)n;
  }
}

static void sendResponse(int fd, int status, const char *reason, const char *ctype,
                         const void *body, size_t bodyLen) {
  char hdr[512];
  int hlen = snprintf(hdr, sizeof hdr,
                      "HTTP/1.1 %d %s\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n"
                      "\r\n",
                      status, reason, ctype, bodyLen);
  if (hlen > 0) sendAll(fd, hdr, (size_t)hlen);
  if (body && bodyLen > 0) sendAll(fd, body, bodyLen);
}

static void handleClient(int fd) {
  struct timeval tv = {.tv_sec = 20, .tv_usec = 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

  NSMutableData *buf = [NSMutableData dataWithCapacity:4096];
  uint8_t tmp[4096];
  NSRange hdrEnd = NSMakeRange(NSNotFound, 0);
  NSData *crlf2 = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];

  while (hdrEnd.location == NSNotFound && buf.length < 65536) {
    ssize_t n = read(fd, tmp, sizeof tmp);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      close(fd);
      return;
    }
    [buf appendBytes:tmp length:(NSUInteger)n];
    hdrEnd = [buf rangeOfData:crlf2 options:0 range:NSMakeRange(0, buf.length)];
  }
  if (hdrEnd.location == NSNotFound) {
    const char *msg = "{\"error\":\"bad request\"}";
    sendResponse(fd, 400, "Bad Request", "application/json", msg, strlen(msg));
    close(fd);
    return;
  }

  NSString *hdrStr = [[NSString alloc] initWithBytes:buf.bytes
                                              length:hdrEnd.location
                                            encoding:NSUTF8StringEncoding];
  NSArray<NSString *> *lines = [hdrStr componentsSeparatedByString:@"\r\n"];
  NSArray<NSString *> *reqLine = [lines.firstObject componentsSeparatedByString:@" "];
  if (reqLine.count < 2) {
    const char *msg = "{\"error\":\"malformed request line\"}";
    sendResponse(fd, 400, "Bad Request", "application/json", msg, strlen(msg));
    close(fd);
    return;
  }
  NSString *method = reqLine[0];
  NSString *path = reqLine[1];
  NSUInteger contentLen = 0;
  for (NSUInteger i = 1; i < lines.count; ++i) {
    NSString *line = lines[i];
    if ([[line lowercaseString] hasPrefix:@"content-length:"]) {
      contentLen = (NSUInteger)[[[line substringFromIndex:15]
          stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] longLongValue];
    }
  }
  if (contentLen > 1024 * 1024) {
    const char *msg = "{\"error\":\"payload too large\"}";
    sendResponse(fd, 413, "Payload Too Large", "application/json", msg, strlen(msg));
    close(fd);
    return;
  }

  NSUInteger bodyStart = hdrEnd.location + 4;
  NSMutableData *body = [NSMutableData dataWithCapacity:contentLen];
  if (buf.length > bodyStart) {
    NSUInteger have = buf.length - bodyStart;
    if (have > contentLen) have = contentLen;
    [body appendBytes:((const uint8_t *)buf.bytes) + bodyStart length:have];
  }
  while (body.length < contentLen) {
    NSUInteger rem = contentLen - body.length;
    ssize_t n = read(fd, tmp, rem < sizeof tmp ? rem : sizeof tmp);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      close(fd);
      return;
    }
    [body appendBytes:tmp length:(NSUInteger)n];
  }

  if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/health"]) {
    char msg[128];
    snprintf(msg, sizeof msg, "{\"ok\":true,\"signer\":%s}", gSigner ? "true" : "false");
    sendResponse(fd, 200, "OK", "application/json", msg, strlen(msg));
    close(fd);
    return;
  }

  if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/absinthe/sign"]) {
    if (!gSigner || !gSignSel) {
      const char *msg = "{\"error\":\"AAAbsintheSigner unavailable\"}";
      sendResponse(fd, 503, "Service Unavailable", "application/json", msg, strlen(msg));
      close(fd);
      return;
    }
    if (body.length == 0) {
      const char *msg = "{\"error\":\"empty body\"}";
      sendResponse(fd, 400, "Bad Request", "application/json", msg, strlen(msg));
      close(fd);
      return;
    }

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSData *sigData = nil;
    __block NSError *signErr = nil;
    void (^cb)(NSData *, NSError *) = ^(NSData *sig, NSError *err) {
      sigData = sig;
      signErr = err;
      dispatch_semaphore_signal(sem);
    };
    ((void (*)(id, SEL, id, id))objc_msgSend)(gSigner, gSignSel, body, cb);
    long timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
    if (timedOut != 0) {
      fprintf(stderr, "absinthe-relay: sign timeout inLen=%lu\n", (unsigned long)body.length);
      const char *msg = "{\"error\":\"signing timeout\"}";
      sendResponse(fd, 504, "Gateway Timeout", "application/json", msg, strlen(msg));
    } else if (sigData.length > 0) {
      fprintf(stderr, "absinthe-relay: signed inLen=%lu -> sigLen=%lu\n",
              (unsigned long)body.length, (unsigned long)sigData.length);
      sendResponse(fd, 200, "OK", "application/octet-stream", sigData.bytes, sigData.length);
    } else {
      fprintf(stderr, "absinthe-relay: sign failed inLen=%lu err=%s\n",
              (unsigned long)body.length, signErr ? signErr.description.UTF8String : "(null)");
      NSString *e = [NSString stringWithFormat:@"{\"error\":\"%@\",\"code\":%ld}",
                                               signErr.domain ?: @"unknown", (long)signErr.code];
      NSData *ed = [e dataUsingEncoding:NSUTF8StringEncoding];
      sendResponse(fd, 502, "Bad Gateway", "application/json", ed.bytes, ed.length);
    }
    close(fd);
    return;
  }

  const char *msg = "{\"error\":\"not found\"}";
  sendResponse(fd, 404, "Not Found", "application/json", msg, strlen(msg));
  close(fd);
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  const char *bindHost = "127.0.0.1";
  int port = 18741;
  for (int i = 1; i + 1 < argc; ++i) {
    if (strcmp(argv[i], "--host") == 0) bindHost = argv[++i];
    else if (strcmp(argv[i], "--port") == 0) port = atoi(argv[++i]);
  }

  @autoreleasepool {
    if (!dlopen("/System/Library/PrivateFrameworks/AppleAccount.framework/AppleAccount", RTLD_NOW)) {
      fprintf(stderr, "absinthe-relay: failed to load AppleAccount.framework: %s\n", dlerror());
      return 1;
    }
    Class cls = NSClassFromString(@"AAAbsintheSigner");
    if (!cls) {
      fprintf(stderr, "absinthe-relay: AAAbsintheSigner class not found\n");
      return 1;
    }
    SEL sharedSel = NSSelectorFromString(@"sharedSigner");
    if ([cls respondsToSelector:sharedSel]) {
      gSigner = ((id (*)(id, SEL))objc_msgSend)((id)cls, sharedSel);
    }
    if (!gSigner) gSigner = [[cls alloc] init];
    gSignSel = NSSelectorFromString(@"signatureForData:completion:");

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
      perror("socket");
      return 1;
    }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bindHost, &addr.sin_addr) != 1) {
      fprintf(stderr, "absinthe-relay: invalid host %s\n", bindHost);
      return 1;
    }
    if (bind(lfd, (struct sockaddr *)&addr, sizeof addr) != 0) {
      perror("bind");
      return 1;
    }
    if (listen(lfd, 32) != 0) {
      perror("listen");
      return 1;
    }

    fprintf(stderr, "absinthe-relay: listening on http://%s:%d\n", bindHost, port);
    fflush(stderr);

    dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
    while (1) {
      int cfd = accept(lfd, NULL, NULL);
      if (cfd < 0) {
        if (errno == EINTR) continue;
        break;
      }
      dispatch_async(q, ^{
        @autoreleasepool {
          handleClient(cfd);
        }
      });
    }
    close(lfd);
  }
  return 0;
}
