// SPDX-License-Identifier: GPL-3.0-or-later

// Clean-room Anisette v3 / v1 provider bridge for AuthKit's akd on iDroid.
//
// On non-Apple hardware without a physical Secure Enclave (SEP) or FairPlayIOKit
// kernel extension, adid cannot locally mint hardware-bound Anisette headers
// (X-Apple-I-MD / X-Apple-I-MD-M / X-Apple-I-MD-RINFO). This dylib hooks
// AKNativeAnisetteService inside akd and supplies valid Anisette data from a
// user-configurable Anisette v3 (or v1) server (default: https://ani.sidestore.io,
// configurable via /private/var/idroid/anisette.conf).

#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

static NSString *const kConfPath = @"/private/var/idroid/anisette.conf";
static NSString *const kStatePath = @"/private/var/idroid/anisette-state.json";
static NSString *const kMetaPath = @"/private/var/idroid/anisette-meta.json";
static NSString *const kLivePath = @"/private/var/idroid/anisette-live.json";
static NSString *const kSmbiosPath = @"/private/var/idroid/smbios.conf";
static NSString *const kLogPath = @"/private/var/idroid/anisette.log";
static NSString *const kDefaultServerURL = @"https://mac-ani.jkcoxson.com";

static NSLock *gLock = nil;
static NSURLSession *gInternalSession = nil;
static NSDictionary<NSString *, NSString *> *gCachedHeaders = nil;
static NSTimeInterval gCachedAt = 0;
static NSDictionary<NSString *, NSString *> *gCachedMeta = nil;
static time_t gCachedMetaMtime = 0;
static BOOL gIsProvider = NO;
static NSString *gProcName = nil;
static BOOL gEnabled = YES;
static NSString *gServerURL = nil;

static void alog(NSString *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
  va_end(ap);

  NSDateFormatter *df = [[NSDateFormatter alloc] init];
  df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
  df.dateFormat = @"HH:mm:ss.SSS";
  NSString *proc = gProcName ?: [NSProcessInfo processInfo].processName ?: @"?";
  NSString *line = [NSString stringWithFormat:@"[%@] [%@] %@\n", [df stringFromDate:[NSDate date]], proc, msg];
  NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
  if (!data) return;

  int fd = open(kLogPath.UTF8String, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
  if (fd >= 0) {
    if (gIsProvider) (void)fchmod(fd, 0666);
    (void)write(fd, data.bytes, data.length);
    close(fd);
  }
}

static NSString *iso8601NowUTC(void) {
  NSDateFormatter *df = [[NSDateFormatter alloc] init];
  df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
  df.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
  df.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss'Z'";
  return [df stringFromDate:[NSDate date]];
}

static void loadConfig(void) {
  gEnabled = YES;
  gServerURL = kDefaultServerURL;

  NSFileManager *fm = [NSFileManager defaultManager];
  [fm createDirectoryAtPath:@"/private/var/idroid"
      withIntermediateDirectories:YES
                       attributes:nil
                            error:nil];

  NSString *txt = [NSString stringWithContentsOfFile:kConfPath
                                            encoding:NSUTF8StringEncoding
                                               error:nil];
  if (!txt || txt.length == 0) {
    NSString *def = [NSString stringWithFormat:@"enabled=1\nurl=%@\n", kDefaultServerURL];
    [def writeToFile:kConfPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    chmod(kConfPath.UTF8String, 0644);
    return;
  }

  for (NSString *raw in [txt componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
    NSString *line = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if (line.length == 0 || [line hasPrefix:@"#"]) continue;
    NSRange eq = [line rangeOfString:@"="];
    if (eq.location == NSNotFound) continue;
    NSString *k = [[line substringToIndex:eq.location]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    NSString *v = [[line substringFromIndex:eq.location + 1]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if ([k isEqualToString:@"enabled"]) {
      gEnabled = !([v isEqualToString:@"0"] || [v.lowercaseString isEqualToString:@"false"]);
    } else if ([k isEqualToString:@"url"] && v.length > 0) {
      while ([v hasSuffix:@"/"]) v = [v substringToIndex:v.length - 1];
      gServerURL = v;
    }
  }
}

static NSDictionary<NSString *, NSString *> *loadSmbiosMap(void) {
  NSMutableDictionary<NSString *, NSString *> *m = [NSMutableDictionary dictionary];
  NSString *txt = [NSString stringWithContentsOfFile:kSmbiosPath
                                            encoding:NSUTF8StringEncoding
                                               error:nil];
  if (!txt) return m;
  for (NSString *raw in [txt componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
    NSRange eq = [raw rangeOfString:@"="];
    if (eq.location == NSNotFound) continue;
    NSString *k = [raw substringToIndex:eq.location];
    NSString *v = [raw substringFromIndex:eq.location + 1];
    if (k.length && v.length) m[k] = v;
  }
  return m;
}

static NSString *deviceUUIDFromSmbios(void) {
  NSString *u = loadSmbiosMap()[@"uuid"];
  if (u.length >= 32) return u.uppercaseString;
  return [[NSUUID UUID] UUIDString].uppercaseString;
}

static NSString *deterministicIdentifierBase64(NSString *uuidStr) {
  NSData *d = [uuidStr dataUsingEncoding:NSUTF8StringEncoding];
  uint8_t digest[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(d.bytes, (CC_LONG)d.length, digest);
  NSData *id16 = [NSData dataWithBytes:digest length:16];
  return [id16 base64EncodedStringWithOptions:0];
}

static NSString *localUserUUIDHeader(NSString *uuidStr) {
  NSData *d = [uuidStr dataUsingEncoding:NSUTF8StringEncoding];
  uint8_t digest[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(d.bytes, (CC_LONG)d.length, digest);
  NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
  for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
    [hex appendFormat:@"%02X", digest[i]];
  }
  return hex;
}

// Synchronous HTTP helper using our internal session (never swizzled).
static NSData *syncHTTPRequest(NSURLRequest *req, NSInteger *outStatus, NSError **outError) {
  __block NSData *resultData = nil;
  __block NSInteger status = 0;
  __block NSError *err = nil;
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);

  NSURLSessionDataTask *task = [gInternalSession
      dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *error) {
          resultData = data;
          if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
            status = ((NSHTTPURLResponse *)resp).statusCode;
          }
          err = error;
          dispatch_semaphore_signal(sem);
        }];
  [task resume];
  dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC);
  if (dispatch_semaphore_wait(sem, deadline) != 0) {
    [task cancel];
    err = [NSError errorWithDomain:@"iDroidAnisette"
                              code:-1001
                          userInfo:@{NSLocalizedDescriptionKey : @"Anisette HTTP request timed out"}];
  }
  if (outStatus) *outStatus = status;
  if (outError) *outError = err;
  return resultData;
}

static NSDictionary *syncApplePlistPOST(NSString *urlStr,
                                        NSDictionary *requestDict,
                                        NSString *clientInfo,
                                        NSString *userAgent,
                                        NSString *deviceID,
                                        NSString *serial) {
  NSURL *url = [NSURL URLWithString:urlStr];
  if (!url) return nil;
  NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = @"POST";
  req.timeoutInterval = 15.0;
  [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
  [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Accept"];
  [req setValue:clientInfo ?: @"<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
      forHTTPHeaderField:@"X-MMe-Client-Info"];
  [req setValue:userAgent ?: @"akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"
      forHTTPHeaderField:@"User-Agent"];
  [req setValue:deviceID forHTTPHeaderField:@"X-Mme-Device-Id"];
  [req setValue:iso8601NowUTC() forHTTPHeaderField:@"X-Apple-I-Client-Time"];
  [req setValue:@"UTC" forHTTPHeaderField:@"X-Apple-I-TimeZone"];
  [req setValue:@"en_US" forHTTPHeaderField:@"X-Apple-Locale"];
  [req setValue:serial ?: @"0" forHTTPHeaderField:@"X-Apple-I-SRL-NO"];

  NSDictionary *payload = @{
    @"Header" : @{},
    @"Request" : requestDict ?: @{},
  };
  NSError *serErr = nil;
  NSData *body = [NSPropertyListSerialization dataWithPropertyList:payload
                                                            format:NSPropertyListXMLFormat_v1_0
                                                           options:0
                                                             error:&serErr];
  if (!body) return nil;
  req.HTTPBody = body;

  NSInteger status = 0;
  NSError *httpErr = nil;
  NSData *respData = syncHTTPRequest(req, &status, &httpErr);
  if (httpErr || !respData || status < 200 || status >= 300) {
    alog(@"Apple plist POST %@ failed status=%ld err=%@", urlStr, (long)status, httpErr.localizedDescription);
    return nil;
  }
  id plist = [NSPropertyListSerialization propertyListWithData:respData
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:nil];
  return [plist isKindOfClass:[NSDictionary class]] ? (NSDictionary *)plist : nil;
}

static NSDictionary *fetchAppleURLBag(NSString *clientInfo, NSString *userAgent, NSString *deviceID) {
  NSURL *url = [NSURL URLWithString:@"https://gsa.apple.com/grandslam/GsService2/lookup"];
  NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = @"GET";
  req.timeoutInterval = 15.0;
  [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Accept"];
  [req setValue:clientInfo ?: @"<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
      forHTTPHeaderField:@"X-MMe-Client-Info"];
  [req setValue:userAgent ?: @"akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"
      forHTTPHeaderField:@"User-Agent"];
  [req setValue:deviceID forHTTPHeaderField:@"X-Mme-Device-Id"];
  [req setValue:iso8601NowUTC() forHTTPHeaderField:@"X-Apple-I-Client-Time"];

  NSInteger status = 0;
  NSError *err = nil;
  NSData *data = syncHTTPRequest(req, &status, &err);
  if (err || !data || status < 200 || status >= 300) {
    alog(@"URL bag lookup failed status=%ld err=%@", (long)status, err.localizedDescription);
    return nil;
  }
  id plist = [NSPropertyListSerialization propertyListWithData:data
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:nil];
  if ([plist isKindOfClass:[NSDictionary class]]) {
    id urls = ((NSDictionary *)plist)[@"urls"];
    if ([urls isKindOfClass:[NSDictionary class]]) return (NSDictionary *)urls;
  }
  return nil;
}

static NSDictionary *loadPersistedV3State(void) {
  NSData *d = [NSData dataWithContentsOfFile:kStatePath];
  if (!d) return nil;
  id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
  if (![obj isKindOfClass:[NSDictionary class]]) return nil;
  NSDictionary *dict = (NSDictionary *)obj;
  if ([dict[@"identifier"] isKindOfClass:[NSString class]] &&
      [dict[@"adi_pb"] isKindOfClass:[NSString class]] &&
      ((NSString *)dict[@"adi_pb"]).length > 0) {
    return dict;
  }
  return nil;
}

static void writePublicMetaFromState(NSDictionary *state) {
  if (!state) return;
  NSMutableDictionary<NSString *, NSString *> *meta = [NSMutableDictionary dictionary];
  if ([state[@"device_id"] isKindOfClass:[NSString class]]) meta[@"device_id"] = state[@"device_id"];
  meta[@"client_info"] = [state[@"client_info"] isKindOfClass:[NSString class]]
                             ? state[@"client_info"]
                             : @"<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
  meta[@"user_agent"] = [state[@"user_agent"] isKindOfClass:[NSString class]]
                            ? state[@"user_agent"]
                            : @"akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0";
  if ([state[@"routing_info"] isKindOfClass:[NSString class]]) {
    meta[@"rinfo"] = state[@"routing_info"];
  }
  NSData *md = [NSJSONSerialization dataWithJSONObject:meta options:0 error:nil];
  if (md) {
    [md writeToFile:kMetaPath atomically:YES];
    chmod(kMetaPath.UTF8String, 0644);
  }
}

static NSDictionary<NSString *, NSString *> *loadPublicMeta(void) {
  struct stat st;
  if (stat(kMetaPath.UTF8String, &st) != 0) return nil;
  [gLock lock];
  if (gCachedMeta && st.st_mtime == gCachedMetaMtime) {
    NSDictionary<NSString *, NSString *> *copy = gCachedMeta;
    [gLock unlock];
    return copy;
  }
  [gLock unlock];

  NSData *d = [NSData dataWithContentsOfFile:kMetaPath];
  if (!d) return nil;
  id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
  if (![obj isKindOfClass:[NSDictionary class]]) return nil;
  NSMutableDictionary<NSString *, NSString *> *m = [NSMutableDictionary dictionary];
  [(NSDictionary *)obj enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
    if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) {
      m[k] = v;
    }
  }];
  NSDictionary<NSString *, NSString *> *frozen = [m copy];
  [gLock lock];
  gCachedMeta = frozen;
  gCachedMetaMtime = st.st_mtime;
  [gLock unlock];
  return frozen;
}

static void writeLiveHeaders(NSDictionary<NSString *, NSString *> *hdrs) {
  if (!hdrs) return;
  NSMutableDictionary *live = [NSMutableDictionary dictionary];
  for (NSString *k in @[
         @"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
         @"X-Mme-Device-Id", @"X-MMe-Client-Info", @"User-Agent"
       ]) {
    if ([hdrs[k] isKindOfClass:[NSString class]] && hdrs[k].length > 0) {
      live[k] = hdrs[k];
    }
  }
  live[@"ts"] = @((long long)[[NSDate date] timeIntervalSince1970]);
  NSData *d = [NSJSONSerialization dataWithJSONObject:live options:0 error:nil];
  if (d) {
    [d writeToFile:kLivePath atomically:YES];
    chmod(kLivePath.UTF8String, 0644);
  }
}

static NSDictionary<NSString *, NSString *> *loadFreshLiveHeaders(BOOL allowRefresh, BOOL forceRefresh) {
  NSDictionary<NSString *, NSString *> *(^readIfFresh)(void) = ^NSDictionary<NSString *, NSString *> *(void) {
    NSData *d = [NSData dataWithContentsOfFile:kLivePath];
    if (!d) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return nil;
    NSDictionary *dict = (NSDictionary *)obj;
    long long ts = [dict[@"ts"] respondsToSelector:@selector(longLongValue)]
                       ? [dict[@"ts"] longLongValue]
                       : 0;
    long long now = (long long)[[NSDate date] timeIntervalSince1970];
    if (ts == 0 || llabs(now - ts) > 3) return nil;
    NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
    [dict enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
      if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) {
        out[k] = v;
      }
    }];
    return out[@"X-Apple-I-MD"].length && out[@"X-Apple-I-MD-M"].length ? out : nil;
  };
  NSDictionary<NSString *, NSString *> *fresh = forceRefresh ? nil : readIfFresh();
  if (fresh || !allowRefresh) return fresh;
  // Trigger akd via AuthKit's public XPC client to mint a fresh live header tuple.
  Class ctrlCls = NSClassFromString(@"AKAnisetteProvisioningController");
  if (ctrlCls) {
    id ctrl = [[ctrlCls alloc] init];
    SEL sel = NSSelectorFromString(@"anisetteDataWithError:");
    if (ctrl && [ctrl respondsToSelector:sel]) {
      NSError *err = nil;
      (void)((id (*)(id, SEL, NSError **))objc_msgSend)(ctrl, sel, &err);
      fresh = readIfFresh();
    }
  }
  return fresh;
}

static void savePersistedV3State(NSDictionary *state) {
  NSData *d = [NSJSONSerialization dataWithJSONObject:state options:0 error:nil];
  if (!d) return;
  [d writeToFile:kStatePath atomically:YES];
  chmod(kStatePath.UTF8String, 0600);
  writePublicMetaFromState(state);
}

static NSString *wsURLStringFromHTTP(NSString *httpBase) {
  if ([httpBase hasPrefix:@"https://"]) {
    return [@"wss://" stringByAppendingString:[httpBase substringFromIndex:8]];
  }
  if ([httpBase hasPrefix:@"http://"]) {
    return [@"ws://" stringByAppendingString:[httpBase substringFromIndex:7]];
  }
  return httpBase;
}

// Perform Anisette v3 WebSocket provisioning to obtain a per-device persistent adi_pb.
static NSDictionary *provisionAnisetteV3(void) {
  NSString *deviceID = deviceUUIDFromSmbios();
  NSString *serial = loadSmbiosMap()[@"serial"] ?: @"0";
  NSString *identifier = deterministicIdentifierBase64(deviceID);

  // 1. Query /v3/client_info
  NSString *clientInfo = @"<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
  NSString *userAgent = @"akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0";
  {
    NSURL *ciURL = [NSURL URLWithString:[gServerURL stringByAppendingString:@"/v3/client_info"]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:ciURL];
    req.timeoutInterval = 10.0;
    NSInteger st = 0;
    NSData *d = syncHTTPRequest(req, &st, nil);
    if (d && st == 200) {
      NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
      if ([j isKindOfClass:[NSDictionary class]]) {
        if ([j[@"client_info"] isKindOfClass:[NSString class]]) clientInfo = j[@"client_info"];
        if ([j[@"user_agent"] isKindOfClass:[NSString class]]) userAgent = j[@"user_agent"];
      }
    } else {
      alog(@"v3 /client_info unavailable (status=%ld), skipping v3 provisioning", (long)st);
      return nil;
    }
  }

  // 2. Fetch Apple URL bag for midStartProvisioning / midFinishProvisioning
  NSDictionary *urls = fetchAppleURLBag(clientInfo, userAgent, deviceID);
  NSString *startURL = urls[@"midStartProvisioning"] ?: @"https://gsa.apple.com/grandslam/GsService2/midStartProvisioning";
  NSString *endURL = urls[@"midFinishProvisioning"] ?: @"https://gsa.apple.com/grandslam/GsService2/midFinishProvisioning";

  // 3. Open WebSocket to wss://<server>/v3/provisioning_session
  NSString *wsStr = [wsURLStringFromHTTP(gServerURL) stringByAppendingString:@"/v3/provisioning_session"];
  NSURL *wsURL = [NSURL URLWithString:wsStr];
  if (!wsURL) return nil;

  alog(@"v3 provisioning start ws=%@ dev=%@", wsStr, deviceID);
  NSURLSessionWebSocketTask *ws = [gInternalSession webSocketTaskWithURL:wsURL];
  [ws resume];

  NSString *routingInfo = @"17106176";
  NSString *adiPB = nil;

  for (int step = 0; step < 8; ++step) {
    __block NSURLSessionWebSocketMessage *msg = nil;
    __block NSError *recvErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [ws receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage *message, NSError *error) {
      msg = message;
      recvErr = error;
      dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC)) != 0) {
      alog(@"v3 ws receive timeout at step %d", step);
      break;
    }
    if (recvErr || !msg) {
      alog(@"v3 ws receive err=%@", recvErr.localizedDescription);
      break;
    }

    NSData *jsonData = (msg.type == NSURLSessionWebSocketMessageTypeString)
                           ? [msg.string dataUsingEncoding:NSUTF8StringEncoding]
                           : msg.data;
    if (!jsonData) break;
    NSDictionary *obj = [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) break;
    NSString *result = obj[@"result"];
    alog(@"v3 ws step %d result=%@", step, result);

    NSDictionary *reply = nil;
    if ([result isEqualToString:@"GiveIdentifier"]) {
      reply = @{@"identifier" : identifier};
    } else if ([result isEqualToString:@"GiveStartProvisioningData"]) {
      NSDictionary *resp = syncApplePlistPOST(startURL, @{}, clientInfo, userAgent, deviceID, serial);
      NSDictionary *rbody = [resp[@"Response"] isKindOfClass:[NSDictionary class]] ? resp[@"Response"] : nil;
      NSString *spim = [rbody[@"spim"] isKindOfClass:[NSString class]] ? rbody[@"spim"] : nil;
      if (!spim) {
        alog(@"v3 midStartProvisioning missing spim");
        break;
      }
      reply = @{@"spim" : spim};
    } else if ([result isEqualToString:@"GiveEndProvisioningData"]) {
      NSString *cpim = [obj[@"cpim"] isKindOfClass:[NSString class]] ? obj[@"cpim"] : nil;
      if (!cpim) break;
      NSDictionary *resp = syncApplePlistPOST(endURL, @{@"cpim" : cpim}, clientInfo, userAgent, deviceID, serial);
      NSDictionary *rbody = [resp[@"Response"] isKindOfClass:[NSDictionary class]] ? resp[@"Response"] : nil;
      NSString *ptm = [rbody[@"ptm"] isKindOfClass:[NSString class]] ? rbody[@"ptm"] : nil;
      NSString *tk = [rbody[@"tk"] isKindOfClass:[NSString class]] ? rbody[@"tk"] : nil;
      id rinfo = rbody[@"X-Apple-I-MD-RINFO"];
      if (rinfo) routingInfo = [NSString stringWithFormat:@"%@", rinfo];
      if (!ptm || !tk) {
        alog(@"v3 midFinishProvisioning missing ptm/tk");
        break;
      }
      reply = @{@"ptm" : ptm, @"tk" : tk};
    } else if ([result isEqualToString:@"ProvisioningSuccess"]) {
      if ([obj[@"adi_pb"] isKindOfClass:[NSString class]]) {
        adiPB = obj[@"adi_pb"];
      }
      break;
    } else {
      alog(@"v3 provisioning error: %@", obj);
      break;
    }

    if (reply) {
      NSData *rdata = [NSJSONSerialization dataWithJSONObject:reply options:0 error:nil];
      NSString *rstr = [[NSString alloc] initWithData:rdata encoding:NSUTF8StringEncoding];
      dispatch_semaphore_t ssem = dispatch_semaphore_create(0);
      __block NSError *sendErr = nil;
      [ws sendMessage:[[NSURLSessionWebSocketMessage alloc] initWithString:rstr]
          completionHandler:^(NSError *error) {
            sendErr = error;
            dispatch_semaphore_signal(ssem);
          }];
      dispatch_semaphore_wait(ssem, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
      if (sendErr) {
        alog(@"v3 ws send err=%@", sendErr.localizedDescription);
        break;
      }
    }
  }

  [ws cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];

  if (!adiPB.length) return nil;
  NSDictionary *state = @{
    @"identifier" : identifier,
    @"adi_pb" : adiPB,
    @"routing_info" : routingInfo,
    @"device_id" : deviceID,
    @"client_info" : clientInfo,
    @"user_agent" : userAgent,
    @"server_url" : gServerURL,
  };
  savePersistedV3State(state);
  alog(@"v3 provisioning succeeded! saved adi_pb (%lu chars) rinfo=%@",
       (unsigned long)adiPB.length, routingInfo);
  return state;
}

static NSDictionary<NSString *, NSString *> *fetchHeadersV3(NSDictionary *state, BOOL *outNeedReprovision) {
  if (outNeedReprovision) *outNeedReprovision = NO;
  NSURL *url = [NSURL URLWithString:[gServerURL stringByAppendingString:@"/v3/get_headers"]];
  if (!url) return nil;
  NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = @"POST";
  req.timeoutInterval = 12.0;
  [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
  [req setValue:@"iDroid/1.0" forHTTPHeaderField:@"User-Agent"];

  NSDictionary *bodyObj = @{
    @"identifier" : state[@"identifier"] ?: @"",
    @"adi_pb" : state[@"adi_pb"] ?: @"",
  };
  req.HTTPBody = [NSJSONSerialization dataWithJSONObject:bodyObj options:0 error:nil];

  NSInteger st = 0;
  NSError *err = nil;
  NSData *data = syncHTTPRequest(req, &st, &err);
  if (err || !data) return nil;

  NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
  if (![json isKindOfClass:[NSDictionary class]]) return nil;

  NSString *md = [json[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ? json[@"X-Apple-I-MD"] : nil;
  NSString *mdm = [json[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] ? json[@"X-Apple-I-MD-M"] : nil;
  if (!md.length || !mdm.length) {
    NSString *res = [json[@"result"] isKindOfClass:[NSString class]] ? json[@"result"] : @"";
    if ([res isEqualToString:@"GetHeadersError"] && outNeedReprovision) *outNeedReprovision = YES;
    alog(@"v3 get_headers failed status=%ld json=%@", (long)st, json);
    return nil;
  }

  NSMutableDictionary<NSString *, NSString *> *hdrs = [NSMutableDictionary dictionary];
  for (NSString *k in json) {
    id v = json[k];
    if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
      hdrs[k] = [NSString stringWithFormat:@"%@", v];
    }
  }
  NSString *devID = state[@"device_id"] ?: deviceUUIDFromSmbios();
  // ani.sidestore.io /v3/get_headers returns a static default rinfo (17106176) that does
  // not reflect the shard Apple assigned during midFinishProvisioning. Always prefer the
  // authoritative routing_info persisted from Apple's midFinishProvisioning response.
  NSString *persistedRinfo =
      [state[@"routing_info"] isKindOfClass:[NSString class]] ? state[@"routing_info"] : nil;
  if (persistedRinfo.length > 0) {
    hdrs[@"X-Apple-I-MD-RINFO"] = persistedRinfo;
  } else if (!hdrs[@"X-Apple-I-MD-RINFO"]) {
    hdrs[@"X-Apple-I-MD-RINFO"] = @"17106176";
  }
  if (!hdrs[@"X-Apple-I-MD-LU"]) hdrs[@"X-Apple-I-MD-LU"] = localUserUUIDHeader(devID);
  if (!hdrs[@"X-Mme-Device-Id"]) hdrs[@"X-Mme-Device-Id"] = devID;
  if ([state[@"client_info"] isKindOfClass:[NSString class]]) {
    hdrs[@"X-MMe-Client-Info"] = state[@"client_info"];
  }
  if ([state[@"user_agent"] isKindOfClass:[NSString class]]) {
    hdrs[@"User-Agent"] = state[@"user_agent"];
  }
  hdrs[@"X-Apple-I-Client-Time"] = iso8601NowUTC();
  return hdrs;
}

static NSDictionary<NSString *, NSString *> *fetchHeadersV1(void) {
  NSURL *url = [NSURL URLWithString:gServerURL];
  if (!url) return nil;
  NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = @"GET";
  req.timeoutInterval = 12.0;
  [req setValue:@"iDroid/1.0" forHTTPHeaderField:@"User-Agent"];

  NSInteger st = 0;
  NSError *err = nil;
  NSData *data = syncHTTPRequest(req, &st, &err);
  if (err || !data || st < 200 || st >= 300) {
    alog(@"v1 GET %@ failed status=%ld err=%@", gServerURL, (long)st, err.localizedDescription);
    return nil;
  }
  NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
  if (![json isKindOfClass:[NSDictionary class]]) return nil;
  if (![json[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ||
      ![json[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]]) {
    return nil;
  }
  NSMutableDictionary<NSString *, NSString *> *hdrs = [NSMutableDictionary dictionary];
  for (NSString *k in json) {
    id v = json[k];
    if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
      hdrs[k] = [NSString stringWithFormat:@"%@", v];
    }
  }
  return hdrs;
}

static NSDictionary<NSString *, NSString *> *fetchAnisetteHeaders(BOOL forceFresh) {
  [gLock lock];
  NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
  if (!forceFresh && gCachedHeaders && (now - gCachedAt) < 1.0) {
    NSDictionary<NSString *, NSString *> *hit = [gCachedHeaders copy];
    [gLock unlock];
    return hit;
  }
  [gLock unlock];

  NSDictionary<NSString *, NSString *> *hdrs = nil;

  // Prefer Anisette v3 (persistent per-device adi_pb).
  NSDictionary *state = loadPersistedV3State();
  if (state && ![state[@"server_url"] isEqualToString:gServerURL]) {
    state = nil;
  }
  if (!state) {
    state = provisionAnisetteV3();
  }
  if (state) {
    BOOL needReprov = NO;
    hdrs = fetchHeadersV3(state, &needReprov);
    if (!hdrs && needReprov) {
      [[NSFileManager defaultManager] removeItemAtPath:kStatePath error:nil];
      state = provisionAnisetteV3();
      if (state) hdrs = fetchHeadersV3(state, NULL);
    }
  }

  // Fallback to Anisette v1 GET / if v3 is unsupported or failed.
  if (!hdrs) {
    alog(@"falling back to Anisette v1 GET %@", gServerURL);
    hdrs = fetchHeadersV1();
  }

  if (hdrs) {
    [gLock lock];
    gCachedHeaders = [hdrs copy];
    gCachedAt = [NSDate timeIntervalSinceReferenceDate];
    [gLock unlock];
    writeLiveHeaders(hdrs);
    alog(@"fetched Anisette OK rinfo=%@ dev=%@", hdrs[@"X-Apple-I-MD-RINFO"], hdrs[@"X-Mme-Device-Id"]);
  } else {
    alog(@"failed to fetch Anisette from %@", gServerURL);
  }
  return hdrs;
}

static id makeAKAnisetteData(NSDictionary<NSString *, NSString *> *hdrs) {
  if (!hdrs) return nil;
  Class cls = NSClassFromString(@"AKAnisetteData");
  if (!cls) {
    alog(@"AKAnisetteData class not found!");
    return nil;
  }
  id obj = [[cls alloc] init];
  if (!obj) return nil;

  NSString *mid = hdrs[@"X-Apple-I-MD-M"];
  NSString *otp = hdrs[@"X-Apple-I-MD"];
  NSString *lu = hdrs[@"X-Apple-I-MD-LU"];
  NSString *devID = hdrs[@"X-Mme-Device-Id"];
  NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"] ?: @"17106176";
  unsigned long long rinfo = strtoull(rinfoStr.UTF8String, NULL, 10);

  SEL setMID = NSSelectorFromString(@"setMachineID:");
  SEL setOTP = NSSelectorFromString(@"setOneTimePassword:");
  SEL setRInfo = NSSelectorFromString(@"setRoutingInfo:");
  SEL setLU = NSSelectorFromString(@"setLocalUserUUID:");
  SEL setDevID = NSSelectorFromString(@"setDeviceID:");
  if ([obj respondsToSelector:setMID]) {
    ((void (*)(id, SEL, id))objc_msgSend)(obj, setMID, mid);
  }
  if ([obj respondsToSelector:setOTP]) {
    ((void (*)(id, SEL, id))objc_msgSend)(obj, setOTP, otp);
  }
  if ([obj respondsToSelector:setRInfo]) {
    ((void (*)(id, SEL, unsigned long long))objc_msgSend)(obj, setRInfo, rinfo);
  }
  if (lu.length && [obj respondsToSelector:setLU]) {
    ((void (*)(id, SEL, id))objc_msgSend)(obj, setLU, lu);
  }
  if (devID.length && [obj respondsToSelector:setDevID]) {
    ((void (*)(id, SEL, id))objc_msgSend)(obj, setDevID, devID);
  }
  return obj;
}

// ---- Swizzled AKNativeAnisetteService methods ----

static void hooked_fetchAnisette(id self, SEL _cmd, BOOL provision, void (^completion)(id, NSError *)) {
  alog(@"hooked fetchAnisetteDataAndProvisionIfNecessary:%d", (int)provision);
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(NO);
    id data = makeAKAnisetteData(hdrs);
    NSError *err = data ? nil : [NSError errorWithDomain:@"AKAnisetteError"
                                                    code:-8004
                                                userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette server unavailable"}];
    if (completion) completion(data, err);
  });
}

static void hooked_legacyAnisette(id self, SEL _cmd, NSString *dsid, void (^completion)(id, NSError *)) {
  alog(@"hooked legacyAnisetteDataForDSID:%@", dsid);
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(NO);
    id data = makeAKAnisetteData(hdrs);
    NSError *err = data ? nil : [NSError errorWithDomain:@"AKAnisetteError"
                                                    code:-8004
                                                userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette server unavailable"}];
    if (completion) completion(data, err);
  });
}

static id hooked_tqAnisetteForDSID(id self, SEL _cmd, uint64_t dsid, NSError **error) {
  alog(@"hooked _tq_anisetteDataForDSID:%llu", (unsigned long long)dsid);
  NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(NO);
  id data = makeAKAnisetteData(hdrs);
  if (!data && error) {
    *error = [NSError errorWithDomain:@"AKAnisetteError"
                                 code:-8004
                             userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette server unavailable"}];
  }
  return data;
}

static id hooked_tqAnisetteLastDSID(id self, SEL _cmd, NSError **error) {
  alog(@"hooked _tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:");
  NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(NO);
  id data = makeAKAnisetteData(hdrs);
  if (!data && error) {
    *error = [NSError errorWithDomain:@"AKAnisetteError"
                                 code:-8004
                             userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette server unavailable"}];
  }
  return data;
}

static void hooked_provisionAnisette(id self, SEL _cmd, void (^completion)(BOOL, NSError *)) {
  alog(@"hooked provisionAnisetteWithCompletion:");
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(YES);
    BOOL ok = (hdrs != nil);
    NSError *err = ok ? nil : [NSError errorWithDomain:@"AKAnisetteError"
                                                  code:-8004
                                              userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette provisioning failed"}];
    if (completion) completion(ok, err);
  });
}

static void hooked_syncAnisette(id self, SEL _cmd, NSData *simData, void (^completion)(BOOL, NSError *)) {
  alog(@"hooked syncAnisetteWithSIMData:");
  if (completion) completion(YES, nil);
}

static void hooked_eraseAnisette(id self, SEL _cmd, void (^completion)(BOOL, NSError *)) {
  alog(@"hooked eraseAnisetteWithCompletion:");
  [gLock lock];
  gCachedHeaders = nil;
  gCachedAt = 0;
  [gLock unlock];
  [[NSFileManager defaultManager] removeItemAtPath:kStatePath error:nil];
  if (completion) completion(YES, nil);
}

// ---- Swizzled AKAppleIDPushHelperService (avoid 30s APNs token semaphore stall) ----

static NSString *hooked_publicAPSTokenString(id self, SEL _cmd) {
  // Without physical Apple SEP activation certificates, apsd never receives an APNs push
  // token and akd otherwise blocks for 30 seconds waiting on a semaphore before every
  // GrandSlam request. Return nil immediately if no token is cached.
  return nil;
}

// ---- NSURLSession header/body alignment & safe redacted response diagnostics ----

static IMP gOrigDataTaskWithReqComp = NULL;
static IMP gOrigDataTaskWithReq = NULL;
static IMP gOrigUploadTaskWithReqData = NULL;
static IMP gOrigUploadTaskWithReqDataComp = NULL;
static IMP gOrigBeginDataTask = NULL;
static IMP gOrigBeginAuthDataTask = NULL;
static IMP gOrigWKLoadRequest = NULL;
static IMP gOrigSignCommonHeaders = NULL;

static NSLock *gRespLock = nil;
static NSMutableDictionary<NSString *, NSMutableData *> *gTaskBodies = nil;
static NSMutableDictionary<NSString *, NSNumber *> *gTaskStatus = nil;
static NSMutableDictionary<NSString *, NSString *> *gTaskURLs = nil;
static NSURL *gLastGetPhotoURL = nil;
static NSDictionary<NSString *, NSString *> *gLastGetPhotoOrigHdrs = nil;
static NSDictionary<NSString *, NSString *> *gLastGetPhotoAlignedHdrs = nil;
static NSTimeInterval gLastGetPhotoProbeAt = 0;

static NSString *taskKeyFor(NSURLSession *session, NSURLSessionTask *task) {
  return [NSString stringWithFormat:@"%p:%lu", (__bridge void *)session,
                                    (unsigned long)task.taskIdentifier];
}

static void logRedactedErrorHeaders(NSString *urlStr, NSHTTPURLResponse *resp) {
  if (!resp || resp.statusCode < 400) return;
  NSMutableArray<NSString *> *parts = [NSMutableArray array];
  [resp.allHeaderFields enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
    (void)stop;
    if (![k isKindOfClass:[NSString class]]) return;
    NSString *lk = [(NSString *)k lowercaseString];
    if ([lk containsString:@"cookie"] || [lk containsString:@"token"] ||
        [lk containsString:@"auth-token"] || [lk isEqualToString:@"authorization"]) {
      [parts addObject:[NSString stringWithFormat:@"%@=<redacted>", k]];
      return;
    }
    if ([lk hasPrefix:@"x-apple-"] || [lk hasPrefix:@"x-mme-"] ||
        [lk isEqualToString:@"www-authenticate"] || [lk isEqualToString:@"content-type"]) {
      [parts addObject:[NSString stringWithFormat:@"%@=%@", k, v]];
    }
  }];
  if (parts.count > 0) {
    [parts sortUsingSelector:@selector(compare:)];
    alog(@"GSA ERR HDRS status=%ld url=%@ [%@]", (long)resp.statusCode, urlStr,
         [parts componentsJoinedByString:@"; "]);
  }
}
static NSMutableSet<NSString *> *gHookedDelegates = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelRespMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelDataMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelCompMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelChalMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelTaskChalMap = nil;

static NSString *safeURLString(NSURL *url) {
  if (!url) return @"";
  NSString *host = url.host ?: @"";
  NSString *path = url.path ?: @"";
  return [NSString stringWithFormat:@"%@://%@%@", url.scheme ?: @"https", host, path];
}

static NSString *headerValueCI(NSDictionary<NSString *, NSString *> *hdrs, NSString *name) {
  for (NSString *k in hdrs) {
    if ([k caseInsensitiveCompare:name] == NSOrderedSame) return hdrs[k];
  }
  return nil;
}

static BOOL isGSATrackedURL(NSURL *url) {
  NSString *host = url.host.lowercaseString;
  if (!host.length) return NO;
  return [host containsString:@"gsa.apple.com"] ||
         [host containsString:@"idmsa.apple.com"] ||
         [host containsString:@"setup.icloud.com"] ||
         [host containsString:@"appleid.apple.com"] ||
         [host containsString:@"auth.itunes.apple.com"] ||
         [host containsString:@"buy.itunes.apple.com"] ||
         [host containsString:@"init.ess.apple.com"];
}

static NSString *shortHashHex4(NSString *s) {
  if (!s.length) return @"-";
  NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
  uint8_t digest[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(d.bytes, (CC_LONG)d.length, digest);
  return [NSString stringWithFormat:@"%02x%02x%02x%02x", digest[0], digest[1], digest[2], digest[3]];
}

static void runGetPhoto401Ablation(void) {
  NSURL *url = nil;
  NSDictionary<NSString *, NSString *> *origHdrs = nil;
  NSDictionary<NSString *, NSString *> *alignedHdrs = nil;
  NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
  [gRespLock lock];
  if (gLastGetPhotoURL && gLastGetPhotoAlignedHdrs && (now - gLastGetPhotoProbeAt) > 15.0) {
    gLastGetPhotoProbeAt = now;
    url = gLastGetPhotoURL;
    origHdrs = gLastGetPhotoOrigHdrs;
    alignedHdrs = gLastGetPhotoAlignedHdrs;
  }
  [gRespLock unlock];
  if (!url || !alignedHdrs) return;

  dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
    @autoreleasepool {
      // Log safe structural info of orig vs aligned (no secrets).
      NSString *origCI = headerValueCI(origHdrs, @"X-MMe-Client-Info") ?: @"-";
      NSString *origLU = headerValueCI(origHdrs, @"X-Apple-I-MD-LU") ?: @"";
      NSString *alignedLU = headerValueCI(alignedHdrs, @"X-Apple-I-MD-LU") ?: @"";
      NSString *origMD = headerValueCI(origHdrs, @"X-Apple-I-MD") ?: @"";
      NSString *alignedMD = headerValueCI(alignedHdrs, @"X-Apple-I-MD") ?: @"";
      alog(@"getPhoto-probe: start origCI=%@ origMD=%@ alignedMD=%@ origLULen=%lu sameLU=%d",
           origCI, shortHashHex4(origMD), shortHashHex4(alignedMD),
           (unsigned long)origLU.length, (int)[origLU isEqualToString:alignedLU]);

      // Extract rhs from Basic auth safely in memory only (never log it).
      NSString *authHdr = headerValueCI(alignedHdrs, @"Authorization");
      NSString *rhsSecret = nil;
      if (authHdr.length > 6 && [[authHdr substringToIndex:6] caseInsensitiveCompare:@"Basic "] == NSOrderedSame) {
        NSData *dec = [[NSData alloc] initWithBase64EncodedString:[authHdr substringFromIndex:6] options:0];
        NSString *s = dec.length ? [[NSString alloc] initWithData:dec encoding:NSUTF8StringEncoding] : nil;
        NSRange col = s ? [s rangeOfString:@":"] : NSMakeRange(NSNotFound, 0);
        if (col.location != NSNotFound) {
          rhsSecret = [s substringFromIndex:col.location + 1];
          BOOL hasTilde = [rhsSecret containsString:@"~"];
          BOOL hasSlash = [rhsSecret containsString:@"/"];
          BOOL hasPlus = [rhsSecret containsString:@"+"];
          BOOL hasDot = [rhsSecret containsString:@"."];
          BOOL hasSpace = [rhsSecret containsString:@" "];
          alog(@"getPhoto-probe: rhsShape len=%lu tilde=%d slash=%d plus=%d dot=%d space=%d",
               (unsigned long)rhsSecret.length, (int)hasTilde, (int)hasSlash,
               (int)hasPlus, (int)hasDot, (int)hasSpace);
        }
      }

      NSString *devID = headerValueCI(alignedHdrs, @"X-Mme-Device-Id") ?: @"";
      NSString *adsid = headerValueCI(alignedHdrs, @"X-Apple-ADSID") ?: @"";
      NSMutableArray<NSDictionary *> *variants = [NSMutableArray array];

      if (origHdrs.count > 0) {
        [variants addObject:@{@"name" : @"orig", @"hdrs" : origHdrs}];
      }
      {
        NSMutableDictionary *h = [alignedHdrs mutableCopy];
        if (origCI.length && ![origCI isEqualToString:@"-"]) h[@"X-MMe-Client-Info"] = origCI;
        [variants addObject:@{@"name" : @"origCI", @"hdrs" : h}];
      }
      {
        NSMutableDictionary *h = [alignedHdrs mutableCopy];
        h[@"X-MMe-Client-Info"] =
            @"<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AppleAccount/1.0 (com.apple.systempreferences/14.0)>";
        h[@"User-Agent"] = @"iOS Mac 16G29 MAC Setup Assistant";
        [variants addObject:@{@"name" : @"macCI_UA", @"hdrs" : h}];
      }
      {
        NSMutableDictionary *h = [alignedHdrs mutableCopy];
        if (origLU.length) {
          h[@"X-Apple-I-MD-LU"] = origLU;
        } else {
          [h removeObjectForKey:@"X-Apple-I-MD-LU"];
        }
        [variants addObject:@{@"name" : @"origLU", @"hdrs" : h}];
      }
      if (devID.length > 0) {
        NSMutableDictionary *h = [alignedHdrs mutableCopy];
        NSData *dd = [devID.uppercaseString dataUsingEncoding:NSUTF8StringEncoding];
        h[@"X-Apple-I-MD-LU"] = [dd base64EncodedStringWithOptions:0];
        [variants addObject:@{@"name" : @"b64LU", @"hdrs" : h}];
      }
      {
        NSMutableDictionary *h = [NSMutableDictionary dictionary];
        if (authHdr.length) h[@"Authorization"] = authHdr;
        if (adsid.length) h[@"X-Apple-ADSID"] = adsid;
        if (origCI.length && ![origCI isEqualToString:@"-"]) h[@"X-MMe-Client-Info"] = origCI;
        [variants addObject:@{@"name" : @"noAnisette", @"hdrs" : h}];
      }
      if (adsid.length > 0 && rhsSecret.length > 0) {
        NSString *pair = [NSString stringWithFormat:@"%@:%@", adsid, rhsSecret];
        NSString *b64 = [[pair dataUsingEncoding:NSUTF8StringEncoding] base64EncodedStringWithOptions:0];
        NSMutableDictionary *h1 = [alignedHdrs mutableCopy];
        h1[@"Authorization"] = [@"Basic " stringByAppendingString:b64];
        [variants addObject:@{@"name" : @"altdsidBasic", @"hdrs" : h1}];

        NSMutableDictionary *h2 = [alignedHdrs mutableCopy];
        [h2 removeObjectForKey:@"Authorization"];
        h2[@"X-Apple-GS-Token"] = b64;
        [variants addObject:@{@"name" : @"gsToken", @"hdrs" : h2}];
      }

      NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      cfg.timeoutIntervalForRequest = 10.0;
      cfg.timeoutIntervalForResource = 15.0;
      NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];
      dispatch_group_t grp = dispatch_group_create();
      for (NSDictionary *v in variants) {
        NSString *vname = v[@"name"];
        NSDictionary<NSString *, NSString *> *vh = v[@"hdrs"];
        NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:url];
        r.HTTPMethod = @"GET";
        for (NSString *k in vh) [r setValue:vh[k] forHTTPHeaderField:k];
        dispatch_group_enter(grp);
        void (^cb)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *resp, NSError *err) {
          NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]]
                             ? [(NSHTTPURLResponse *)resp statusCode]
                             : 0;
          NSString *rc = [resp isKindOfClass:[NSHTTPURLResponse class]]
                             ? headerValueCI((NSDictionary<NSString *, NSString *> *)[(NSHTTPURLResponse *)resp allHeaderFields], @"x-apple-reason-code")
                             : nil;
          alog(@"getPhoto-probe [%@]: status=%ld len=%lu reason=%@ err=%@",
               vname, (long)sc, (unsigned long)data.length, rc ?: @"-", err.localizedDescription ?: @"-");
          dispatch_group_leave(grp);
        };
        NSURLSessionDataTask *t = gOrigDataTaskWithReqComp
                                      ? ((id (*)(id, SEL, id, id))gOrigDataTaskWithReqComp)(
                                            sess, @selector(dataTaskWithRequest:completionHandler:), r, cb)
                                      : [sess dataTaskWithRequest:r completionHandler:cb];
        [t resume];
      }
      dispatch_group_wait(grp, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC));
      [sess finishTasksAndInvalidate];
    }
  });
}

static void logRedactedGSAResponse(NSString *urlStr, NSInteger statusCode, NSData *body, NSError *err) {
  if (err) {
    alog(@"GSA RESP status=%ld url=%@ err=%@(%ld) %@",
         (long)statusCode, urlStr, err.domain, (long)err.code, err.localizedDescription);
    return;
  }
  if (!body.length) {
    alog(@"GSA RESP status=%ld url=%@ empty body", (long)statusCode, urlStr);
    return;
  }
  id plist = [NSPropertyListSerialization propertyListWithData:body
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:nil];
  if ([plist isKindOfClass:[NSDictionary class]]) {
    NSDictionary *dict = (NSDictionary *)plist;
    NSDictionary *resp = [dict[@"Response"] isKindOfClass:[NSDictionary class]] ? dict[@"Response"] : dict;
    NSDictionary *st = [resp[@"Status"] isKindOfClass:[NSDictionary class]] ? resp[@"Status"] : nil;
    id ec = st[@"ec"] ?: resp[@"ec"];
    id em = st[@"em"] ?: resp[@"em"];
    id hs = st[@"hs"];
    id au = st[@"au"];
    id ed = st[@"ed"];
    NSMutableString *extra = [NSMutableString string];
    if (statusCode >= 400 || [urlStr containsString:@"setup.icloud.com"]) {
      NSArray *pk = [[dict allKeys] sortedArrayUsingSelector:@selector(compare:)];
      [extra appendFormat:@" plistKeys=[%@]", [pk componentsJoinedByString:@","]];
      // Non-secret status/error fields only (never log tokens, emails, names, cookies, or IDs).
      for (NSString *k in @[
             @"status", @"status-message", @"localizedError", @"error", @"errorCode",
             @"errorMessage", @"errorTitle", @"code", @"title", @"message", @"reason",
             @"protocolVersion"
           ]) {
        id v = dict[k] ?: (resp != dict ? resp[k] : nil);
        if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
          NSString *sv = [NSString stringWithFormat:@"%@", v];
          if (sv.length > 160) sv = [[sv substringToIndex:160] stringByAppendingString:@"..."];
          [extra appendFormat:@" %@=%@", k, sv];
        }
      }
      if ([dict[@"delegates"] isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dd = (NSDictionary *)dict[@"delegates"];
        NSMutableArray<NSString *> *dparts = [NSMutableArray array];
        for (id dk in [[dd allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
          id dv = dd[dk];
          if ([dv isKindOfClass:[NSDictionary class]]) {
            id dst = ((NSDictionary *)dv)[@"status"];
            id dmsg = ((NSDictionary *)dv)[@"status-message"];
            [dparts addObject:[NSString stringWithFormat:@"%@:(st=%@,msg=%@)", dk, dst, dmsg]];
          }
        }
        if (dparts.count > 0) {
          [extra appendFormat:@" delStatus=[%@]", [dparts componentsJoinedByString:@";"]];
        }
      }
    }
    alog(@"GSA RESP status=%ld url=%@ len=%lu ec=%@ hs=%@ au=%@ em=%@ ed=%@%@",
         (long)statusCode, urlStr, (unsigned long)body.length, ec, hs, au, em, ed, extra);
  } else {
    id json = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
    if ([json isKindOfClass:[NSDictionary class]]) {
      NSDictionary *jd = (NSDictionary *)json;
      NSArray *jk = [[jd allKeys] sortedArrayUsingSelector:@selector(compare:)];
      alog(@"GSA RESP status=%ld url=%@ len=%lu jsonKeys=[%@] code=%@ status=%@ title=%@",
           (long)statusCode, urlStr, (unsigned long)body.length,
           [jk componentsJoinedByString:@","],
           jd[@"errorCode"] ?: jd[@"code"] ?: jd[@"ec"],
           jd[@"status"], jd[@"title"] ?: jd[@"error"]);
    } else {
      alog(@"GSA RESP status=%ld url=%@ len=%lu (non-plist)",
           (long)statusCode, urlStr, (unsigned long)body.length);
    }
  }
}

static NSString *alignClientInfoPreservingApp(NSString *origCI, NSString *anisetteCI) {
  if (!anisetteCI.length) return origCI;
  // X-MMe-Client-Info has three angle-bracket segments: <Model> <OS> <App>.
  // Keep the first two from the provisioned Anisette profile and preserve the
  // caller's third <App> segment when present (e.g. AppleAccount/Preferences).
  NSRange firstClose = [anisetteCI rangeOfString:@">"];
  if (firstClose.location == NSNotFound) return anisetteCI;
  NSRange secondClose = [anisetteCI rangeOfString:@">"
                                          options:0
                                            range:NSMakeRange(NSMaxRange(firstClose),
                                                              anisetteCI.length - NSMaxRange(firstClose))];
  if (secondClose.location == NSNotFound) return anisetteCI;
  NSString *machinePrefix = [anisetteCI substringToIndex:NSMaxRange(secondClose)];

  if (!origCI.length) return anisetteCI;
  NSRange oFirst = [origCI rangeOfString:@">"];
  if (oFirst.location == NSNotFound) return anisetteCI;
  NSRange oSecond = [origCI rangeOfString:@">"
                                  options:0
                                    range:NSMakeRange(NSMaxRange(oFirst),
                                                      origCI.length - NSMaxRange(oFirst))];
  if (oSecond.location == NSNotFound) return anisetteCI;
  NSString *appSuffix = [[origCI substringFromIndex:NSMaxRange(oSecond)]
      stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
  if (!appSuffix.length) return anisetteCI;
  return [NSString stringWithFormat:@"%@ %@", machinePrefix, appSuffix];
}

static NSUInteger replaceDeviceIDInPlist(id obj, NSString *origDev, NSString *devID) {
  if (!obj || !origDev.length || !devID.length) return 0;
  if ([origDev caseInsensitiveCompare:devID] == NSOrderedSame) return 0;
  NSUInteger count = 0;
  if ([obj isKindOfClass:[NSMutableDictionary class]]) {
    NSMutableDictionary *d = (NSMutableDictionary *)obj;
    NSArray *keys = [d allKeys];
    for (id k in keys) {
      id v = d[k];
      if ([v isKindOfClass:[NSString class]]) {
        if ([(NSString *)v caseInsensitiveCompare:origDev] == NSOrderedSame) {
          d[k] = devID;
          count++;
        }
      } else {
        count += replaceDeviceIDInPlist(v, origDev, devID);
      }
    }
  } else if ([obj isKindOfClass:[NSMutableArray class]]) {
    NSMutableArray *a = (NSMutableArray *)obj;
    for (NSUInteger i = 0; i < a.count; i++) {
      id v = a[i];
      if ([v isKindOfClass:[NSString class]]) {
        if ([(NSString *)v caseInsensitiveCompare:origDev] == NSOrderedSame) {
          a[i] = devID;
          count++;
        }
      } else {
        count += replaceDeviceIDInPlist(v, origDev, devID);
      }
    }
  }
  return count;
}

static BOOL requestHasAnisetteHeader(NSDictionary<NSString *, NSString *> *hdrs) {
  for (NSString *k in hdrs) {
    if ([k caseInsensitiveCompare:@"X-Apple-I-MD-M"] == NSOrderedSame ||
        [k caseInsensitiveCompare:@"X-Apple-I-MD"] == NSOrderedSame) {
      return YES;
    }
  }
  return NO;
}

static BOOL isGSAAuthEndpoint(NSURL *url) {
  if (!isGSATrackedURL(url)) return NO;
  NSString *path = url.path ?: @"";
  // URL bag lookup does not require Anisette/client-info rewriting.
  if ([path containsString:@"/lookup"] || [path containsString:@"/fetchGlobalConfigs"]) return NO;
  return YES;
}

static void alignMutableURLRequestInPlace(NSMutableURLRequest *mreq) {
  if (!mreq) return;
  NSDictionary<NSString *, NSString *> *reqHdrs = mreq.allHTTPHeaderFields;
  BOOL hasAnisette = requestHasAnisetteHeader(reqHdrs);
  BOOL isAuth = isGSAAuthEndpoint(mreq.URL);
  if (!hasAnisette && !isAuth) return;

  NSString *origDev = headerValueCI(reqHdrs, @"X-Mme-Device-Id");
  NSString *freshTime = iso8601NowUTC();

  NSString *md = nil, *mdm = nil, *rinfo = nil, *lu = nil, *devID = nil, *ci = nil, *ua = nil;
  if (gIsProvider) {
    NSDictionary<NSString *, NSString *> *snap = nil;
    BOOL stale = NO;
    [gLock lock];
    NSTimeInterval age = [NSDate timeIntervalSinceReferenceDate] - gCachedAt;
    if (gCachedHeaders && age < 1.5) {
      snap = [gCachedHeaders copy];
    } else {
      stale = YES;
    }
    [gLock unlock];
    if (stale || !snap) {
      snap = fetchAnisetteHeaders(NO);
    }
    if (!snap) return;
    md = snap[@"X-Apple-I-MD"];
    mdm = snap[@"X-Apple-I-MD-M"];
    rinfo = snap[@"X-Apple-I-MD-RINFO"];
    lu = snap[@"X-Apple-I-MD-LU"];
    devID = snap[@"X-Mme-Device-Id"];
    ci = snap[@"X-MMe-Client-Info"];
    ua = snap[@"User-Agent"];
  } else {
    NSDictionary<NSString *, NSString *> *meta = loadPublicMeta();
    if (!meta) return;
    rinfo = meta[@"rinfo"];
    devID = meta[@"device_id"];
    ci = meta[@"client_info"];
    ua = meta[@"user_agent"];
    // Client processes (Preferences/AppleAccount/AppStore/iTunes) calling setup.icloud.com
    // or auth endpoints need the complete live OTP tuple minted by akd (including a matching
    // X-Apple-I-MD-LU and X-Mme-Device-Id), even when the caller already attached partial
    // Anisette headers computed against a stale local device identifier.
    NSString *host = mreq.URL.host.lowercaseString ?: @"";
    NSString *path = mreq.URL.path ?: @"";
    BOOL isICloudOrStore = [host containsString:@"setup.icloud.com"] ||
                           [host containsString:@"auth.itunes.apple.com"] ||
                           [host containsString:@"buy.itunes.apple.com"] ||
                           [path containsString:@"/setup/signin/"] ||
                           [path containsString:@"/setup/account/"];
    if (isICloudOrStore || !hasAnisette) {
      BOOL isSignin = [path containsString:@"/setup/signin/"] || [path containsString:@"/setup/account/"];
      BOOL alreadyAligned = hasAnisette && origDev.length && devID.length &&
                            [origDev caseInsensitiveCompare:devID] == NSOrderedSame;
      NSDictionary<NSString *, NSString *> *live =
          loadFreshLiveHeaders(isICloudOrStore, isSignin && !alreadyAligned);
      if (live) {
        md = live[@"X-Apple-I-MD"];
        mdm = live[@"X-Apple-I-MD-M"];
        if (live[@"X-Apple-I-MD-RINFO"].length) rinfo = live[@"X-Apple-I-MD-RINFO"];
        if (live[@"X-Apple-I-MD-LU"].length) lu = live[@"X-Apple-I-MD-LU"];
        if (live[@"X-Mme-Device-Id"].length) devID = live[@"X-Mme-Device-Id"];
      }
    }
    if (!lu.length && devID.length) {
      lu = localUserUUIDHeader(devID);
    }
  }

  if (md) [mreq setValue:md forHTTPHeaderField:@"X-Apple-I-MD"];
  if (mdm) [mreq setValue:mdm forHTTPHeaderField:@"X-Apple-I-MD-M"];
  if (rinfo && (gIsProvider || hasAnisette || md != nil || headerValueCI(reqHdrs, @"X-Apple-I-MD-RINFO"))) {
    [mreq setValue:rinfo forHTTPHeaderField:@"X-Apple-I-MD-RINFO"];
  }
  if (lu && (gIsProvider || hasAnisette || md != nil || headerValueCI(reqHdrs, @"X-Apple-I-MD-LU"))) {
    [mreq setValue:lu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
  }
  if (devID && (gIsProvider || hasAnisette || isAuth || origDev)) {
    [mreq setValue:devID forHTTPHeaderField:@"X-Mme-Device-Id"];
    if (headerValueCI(reqHdrs, @"Device-UDID")) {
      [mreq setValue:devID forHTTPHeaderField:@"Device-UDID"];
    }
  }
  if (gIsProvider || hasAnisette || md != nil) {
    [mreq setValue:freshTime forHTTPHeaderField:@"X-Apple-I-Client-Time"];
  }
  // Align X-MMe-Client-Info with the provisioned Anisette machine profile so Apple's
  // GrandSlam and setup.icloud.com servers see a consistent hardware/OS pair. On
  // setup.icloud.com, preserve the caller's third <App> segment (e.g. AppleAccount).
  NSString *host = mreq.URL.host.lowercaseString ?: @"";
  if (isAuth || hasAnisette) {
    if ([host containsString:@"setup.icloud.com"]) {
      NSString *origCI = headerValueCI(reqHdrs, @"X-MMe-Client-Info");
      if (ci && origCI.length) {
        [mreq setValue:alignClientInfoPreservingApp(origCI, ci) forHTTPHeaderField:@"X-MMe-Client-Info"];
      }
    } else {
      if (ci) [mreq setValue:ci forHTTPHeaderField:@"X-MMe-Client-Info"];
      if (ua && ([host containsString:@"gsa.apple.com"] || [host containsString:@"idmsa.apple.com"])) {
        [mreq setValue:ua forHTTPHeaderField:@"User-Agent"];
      }
    }
  }

  // Also align Request.cpd (GrandSlam) and top-level plist bodies (e.g. setup.icloud.com
  // /setup/signin/v2/login) so embedded Anisette & Device-ID fields match the HTTP headers
  // (never log credentials/A2k/M1/passwords/emails/tokens).
  NSString *cpdSummary = @"none";
  NSUInteger bodyDevReplaced = 0;
  if (mreq.HTTPBody.length > 0 && isGSATrackedURL(mreq.URL)) {
    NSPropertyListFormat fmt = NSPropertyListXMLFormat_v1_0;
    id plist = [NSPropertyListSerialization propertyListWithData:mreq.HTTPBody
                                                         options:NSPropertyListMutableContainersAndLeaves
                                                          format:&fmt
                                                           error:nil];
    if ([plist isKindOfClass:[NSMutableDictionary class]]) {
      NSMutableDictionary *root = (NSMutableDictionary *)plist;
      BOOL modified = NO;
      NSMutableDictionary *reqDict =
          [root[@"Request"] isKindOfClass:[NSMutableDictionary class]] ? root[@"Request"] : nil;
      NSMutableDictionary *cpd =
          [reqDict[@"cpd"] isKindOfClass:[NSMutableDictionary class]] ? reqDict[@"cpd"] : nil;
      if (cpd) {
        NSString *cpdOrigDev = [cpd[@"X-Mme-Device-Id"] isKindOfClass:[NSString class]] ? cpd[@"X-Mme-Device-Id"] : @"";
        NSString *cpdOrigRinfo = cpd[@"X-Apple-I-MD-RINFO"] ? [NSString stringWithFormat:@"%@", cpd[@"X-Apple-I-MD-RINFO"]] : @"";
        if (md) cpd[@"X-Apple-I-MD"] = md;
        if (mdm) cpd[@"X-Apple-I-MD-M"] = mdm;
        if (rinfo) cpd[@"X-Apple-I-MD-RINFO"] = rinfo;
        if (lu && cpd[@"X-Apple-I-MD-LU"]) cpd[@"X-Apple-I-MD-LU"] = lu;
        if (devID) cpd[@"X-Mme-Device-Id"] = devID;
        if (cpd[@"X-Apple-I-Client-Time"]) cpd[@"X-Apple-I-Client-Time"] = freshTime;
        // Strip failed SEP BAA attestation fields that do not apply to the provisioned Mac client.
        [cpd removeObjectForKey:@"x-apple-baa-error"];
        [cpd removeObjectForKey:@"x-apple-baa-time"];
        [cpd removeObjectForKey:@"x-apple-baa-version"];
        modified = YES;
        NSArray *keys = [[cpd allKeys] sortedArrayUsingSelector:@selector(compare:)];
        cpdSummary = [NSString stringWithFormat:@"origDev=%@ origRinfo=%@ keys=%@",
                                                cpdOrigDev, cpdOrigRinfo, [keys componentsJoinedByString:@","]];
      }
      if (origDev.length && devID.length) {
        bodyDevReplaced = replaceDeviceIDInPlist(root, origDev, devID);
        if (bodyDevReplaced > 0) modified = YES;
      }
      if (modified) {
        NSData *newBody = [NSPropertyListSerialization dataWithPropertyList:root
                                                                     format:fmt
                                                                    options:0
                                                                      error:nil];
        if (newBody) {
          mreq.HTTPBody = newBody;
          if (headerValueCI(mreq.allHTTPHeaderFields, @"Content-Length")) {
            [mreq setValue:[NSString stringWithFormat:@"%lu", (unsigned long)newBody.length]
                forHTTPHeaderField:@"Content-Length"];
          }
        }
      }
    }
  }

  if (isGSATrackedURL(mreq.URL)) {
    NSDictionary<NSString *, NSString *> *ah = mreq.allHTTPHeaderFields;
    NSString *extra = @"";
    if ([host containsString:@"setup.icloud.com"]) {
      NSArray *hkeys = [[ah allKeys] sortedArrayUsingSelector:@selector(compare:)];
      NSString *authHdr = headerValueCI(ah, @"Authorization");
      NSString *authScheme = @"none";
      if (authHdr.length > 0) {
        NSRange sp = [authHdr rangeOfString:@" "];
        authScheme = sp.location != NSNotFound ? [authHdr substringToIndex:sp.location] : @"present";
        if ([authScheme isEqualToString:@"Basic"] && sp.location != NSNotFound) {
          NSString *b64 = [[authHdr substringFromIndex:sp.location + 1]
              stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
          NSData *dec = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
          if (dec.length > 0) {
            NSString *s = [[NSString alloc] initWithData:dec encoding:NSUTF8StringEncoding];
            NSRange col = s ? [s rangeOfString:@":"] : NSMakeRange(NSNotFound, 0);
            if (col.location != NSNotFound) {
              NSString *lhs = [s substringToIndex:col.location];
              NSString *rhs = [s substringFromIndex:col.location + 1];
              BOOL lhsNumeric = lhs.length > 0 &&
                  [lhs rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound;
              BOOL rhsHasDash = [rhs containsString:@"-"];
              BOOL rhsHasColon = [rhs containsString:@":"];
              BOOL rhsHasEq = [rhs containsString:@"="];
              authScheme = [NSString stringWithFormat:@"Basic(lhsLen=%lu,num=%d,rhsLen=%lu,dash=%d,col=%d,eq=%d)",
                                                      (unsigned long)lhs.length, (int)lhsNumeric,
                                                      (unsigned long)rhs.length, (int)rhsHasDash,
                                                      (int)rhsHasColon, (int)rhsHasEq];
            }
          }
        }
      }
      NSString *bodyInfo = @"";
      if (mreq.HTTPBody.length > 0) {
        id bp = [NSPropertyListSerialization propertyListWithData:mreq.HTTPBody
                                                          options:NSPropertyListImmutable
                                                           format:NULL
                                                            error:nil];
        if ([bp isKindOfClass:[NSDictionary class]]) {
          NSDictionary *bd = (NSDictionary *)bp;
          NSArray *bk = [[bd allKeys] sortedArrayUsingSelector:@selector(compare:)];
          NSMutableString *sub = [NSMutableString stringWithFormat:@" bodyKeys=[%@]",
                                                                   [bk componentsJoinedByString:@","]];
          if ([bd[@"protocolVersion"] isKindOfClass:[NSString class]]) {
            [sub appendFormat:@" proto=%@", bd[@"protocolVersion"]];
          }
          if ([bd[@"delegates"] isKindOfClass:[NSDictionary class]]) {
            NSDictionary *dd = (NSDictionary *)bd[@"delegates"];
            NSArray *dk = [[dd allKeys] sortedArrayUsingSelector:@selector(compare:)];
            [sub appendFormat:@" delegates=[%@]", [dk componentsJoinedByString:@","]];
            id mm = dd[@"com.apple.mobileme"];
            if ([mm isKindOfClass:[NSDictionary class]]) {
              NSArray *mk = [[(NSDictionary *)mm allKeys] sortedArrayUsingSelector:@selector(compare:)];
              [sub appendFormat:@" mmKeys=[%@]", [mk componentsJoinedByString:@","]];
            }
          }
          if ([bd[@"userInfo"] isKindOfClass:[NSDictionary class]]) {
            NSDictionary *ud = (NSDictionary *)bd[@"userInfo"];
            NSArray *uk = [[ud allKeys] sortedArrayUsingSelector:@selector(compare:)];
            [sub appendFormat:@" userInfoKeys=[%@]", [uk componentsJoinedByString:@","]];
            id cid = ud[@"client-id"];
            if ([cid isKindOfClass:[NSString class]]) {
              NSString *cs = (NSString *)cid;
              BOOL eqOrig = origDev.length > 0 && [cs caseInsensitiveCompare:origDev] == NSOrderedSame;
              BOOL eqDev = devID.length > 0 && [cs caseInsensitiveCompare:devID] == NSOrderedSame;
              [sub appendFormat:@" clientIdLen=%lu(eqOrig=%d,eqDev=%d)",
                                (unsigned long)cs.length, (int)eqOrig, (int)eqDev];
            }
          }
          bodyInfo = sub;
        }
      }
      NSString *adsid = headerValueCI(ah, @"X-Apple-ADSID");
      NSString *adsidDesc = @"none";
      if (adsid.length > 0) {
        BOOL adNum = [adsid rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound;
        BOOL adDash = [adsid containsString:@"-"];
        adsidDesc = [NSString stringWithFormat:@"len=%lu,num=%d,dash=%d",
                                               (unsigned long)adsid.length, (int)adNum, (int)adDash];
      }
      extra = [NSString stringWithFormat:@" auth=%@ adsid=(%@) mdHash=%@/%@ mdLen=%lu/%lu luLen=%lu ua=%@ bodyDevRep=%lu hasStream=%d clen=%@ hdrKeys=[%@] bodyLen=%lu%@",
                                         authScheme, adsidDesc,
                                         shortHashHex4(headerValueCI(ah, @"X-Apple-I-MD")),
                                         shortHashHex4(headerValueCI(ah, @"X-Apple-I-MD-M")),
                                         (unsigned long)headerValueCI(ah, @"X-Apple-I-MD").length,
                                         (unsigned long)headerValueCI(ah, @"X-Apple-I-MD-M").length,
                                         (unsigned long)headerValueCI(ah, @"X-Apple-I-MD-LU").length,
                                         headerValueCI(ah, @"User-Agent") ?: @"-",
                                         (unsigned long)bodyDevReplaced,
                                         (int)(mreq.HTTPBodyStream != nil),
                                         headerValueCI(ah, @"Content-Length") ?: @"-",
                                         [hkeys componentsJoinedByString:@","],
                                         (unsigned long)mreq.HTTPBody.length, bodyInfo];
    }
    alog(@"GSA REQ %@ %@ rinfo=%@ dev=%@ origDev=%@ hasMD=%d md=%@ ci=%@ cpd=[%@]%@",
         mreq.HTTPMethod ?: @"GET", safeURLString(mreq.URL),
         headerValueCI(ah, @"X-Apple-I-MD-RINFO"), headerValueCI(ah, @"X-Mme-Device-Id"), origDev,
         requestHasAnisetteHeader(ah), shortHashHex4(headerValueCI(ah, @"X-Apple-I-MD")),
         headerValueCI(ah, @"X-MMe-Client-Info"), cpdSummary, extra);
  }
}

static NSURLRequest *alignAnisetteHeaders(NSURLRequest *req) {
  if (!req) return req;
  NSDictionary<NSString *, NSString *> *reqHdrs = req.allHTTPHeaderFields;
  BOOL hasAnisette = requestHasAnisetteHeader(reqHdrs);
  if (!hasAnisette && !isGSAAuthEndpoint(req.URL)) return req;
  // CFNetwork re-dispatches already-aligned POST requests internally with delegate=nil after
  // moving HTTPBody into HTTPBodyStream / attaching Content-Length. Never mutableCopy those
  // requests, or the underlying body stream / Content-Length pairing can be lost.
  NSString *curDev = headerValueCI(reqHdrs, @"X-Mme-Device-Id");
  NSDictionary<NSString *, NSString *> *meta = gIsProvider ? nil : loadPublicMeta();
  NSString *expectedDev = nil;
  if (gIsProvider) {
    [gLock lock];
    expectedDev = gCachedHeaders[@"X-Mme-Device-Id"];
    [gLock unlock];
  } else {
    expectedDev = meta[@"device_id"];
  }
  if (hasAnisette && curDev.length && expectedDev.length &&
      [curDev caseInsensitiveCompare:expectedDev] == NSOrderedSame &&
      req.HTTPBody == nil &&
      (req.HTTPBodyStream != nil || headerValueCI(reqHdrs, @"Content-Length") != nil)) {
    if (isGSATrackedURL(req.URL)) {
      NSArray *ptKeys = [[reqHdrs allKeys] sortedArrayUsingSelector:@selector(compare:)];
      alog(@"GSA REQ PASS-THROUGH %@ %@ hasStream=%d clen=%@ mdHash=%@ hdrKeys=[%@]",
           req.HTTPMethod ?: @"GET", safeURLString(req.URL),
           (int)(req.HTTPBodyStream != nil),
           headerValueCI(reqHdrs, @"Content-Length") ?: @"-",
           shortHashHex4(headerValueCI(reqHdrs, @"X-Apple-I-MD")),
           [ptKeys componentsJoinedByString:@","]);
    }
    return req;
  }
  NSMutableURLRequest *mreq = [req mutableCopy];
  alignMutableURLRequestInPlace(mreq);
  if ([req.URL.path containsString:@"/setup/account/getPhoto"] &&
      headerValueCI(reqHdrs, @"Authorization") != nil &&
      !(curDev.length && expectedDev.length &&
        [curDev caseInsensitiveCompare:expectedDev] == NSOrderedSame)) {
    [gRespLock lock];
    gLastGetPhotoURL = [req.URL copy];
    gLastGetPhotoOrigHdrs = [reqHdrs copy];
    gLastGetPhotoAlignedHdrs = [mreq.allHTTPHeaderFields copy];
    [gRespLock unlock];
  }
  return mreq;
}

static NSURLSessionDataTask *hooked_dataTaskWithReqComp(
    NSURLSession *self, SEL _cmd, NSURLRequest *request,
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
  if (self == gInternalSession) {
    return ((NSURLSessionDataTask *(*)(id, SEL, id, id))gOrigDataTaskWithReqComp)(
        self, _cmd, request, completionHandler);
  }
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  BOOL logReq = isGSATrackedURL(aligned.URL) || requestHasAnisetteHeader(aligned.allHTTPHeaderFields);
  NSString *u = safeURLString(aligned.URL);
  if (logReq) {
    alog(@"HTTP %@ %@", aligned.HTTPMethod ?: @"GET", u);
  }
  void (^wrapped)(NSData *, NSURLResponse *, NSError *) = completionHandler;
  if (logReq && completionHandler) {
    wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
      NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
      if (isGSATrackedURL(aligned.URL)) {
        if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
          logRedactedErrorHeaders(u, (NSHTTPURLResponse *)resp);
        }
        logRedactedGSAResponse(u, sc, data, err);
      } else {
        alog(@"HTTP RESP %ld %@ len=%lu err=%@", (long)sc, u, (unsigned long)data.length, err.localizedDescription);
      }
      completionHandler(data, resp, err);
    };
  }
  return ((NSURLSessionDataTask *(*)(id, SEL, id, id))gOrigDataTaskWithReqComp)(
      self, _cmd, aligned, wrapped);
}

static void hooked_dynDelegateResp(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionDataTask *task,
    NSURLResponse *resp, void (^completionHandler)(NSURLSessionResponseDisposition)) {
  if (task && [resp isKindOfClass:[NSHTTPURLResponse class]]) {
    NSString *tkey = taskKeyFor(session, task);
    [gRespLock lock];
    if (gTaskURLs[tkey]) {
      gTaskStatus[tkey] = @(((NSHTTPURLResponse *)resp).statusCode);
    }
    [gRespLock unlock];
  }
  NSValue *v = gOrigDelRespMap[NSStringFromClass([self class])];
  IMP orig = v ? (IMP)v.pointerValue : NULL;
  if (orig) ((void (*)(id, SEL, id, id, id, id))orig)(self, _cmd, session, task, resp, completionHandler);
}

static void hooked_dynDelegateData(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionDataTask *task, NSData *data) {
  if (task && data.length > 0) {
    NSString *tkey = taskKeyFor(session, task);
    [gRespLock lock];
    NSMutableData *buf = gTaskBodies[tkey];
    if (buf && buf.length < 65536) {
      [buf appendData:data];
    }
    [gRespLock unlock];
  }
  NSValue *v = gOrigDelDataMap[NSStringFromClass([self class])];
  IMP orig = v ? (IMP)v.pointerValue : NULL;
  if (orig) ((void (*)(id, SEL, id, id, id))orig)(self, _cmd, session, task, data);
}

static void hooked_dynDelegateComplete(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionTask *task, NSError *error) {
  if (task) {
    NSString *tkey = taskKeyFor(session, task);
    NSString *u = nil;
    NSData *body = nil;
    NSInteger sc = 0;
    [gRespLock lock];
    u = gTaskURLs[tkey];
    if (u) {
      body = [gTaskBodies[tkey] copy];
      sc = gTaskStatus[tkey].integerValue;
      [gTaskURLs removeObjectForKey:tkey];
      [gTaskBodies removeObjectForKey:tkey];
      [gTaskStatus removeObjectForKey:tkey];
    }
    [gRespLock unlock];
    if (u) {
      if (sc == 0 && [task.response isKindOfClass:[NSHTTPURLResponse class]]) {
        sc = ((NSHTTPURLResponse *)task.response).statusCode;
      }
      if ([task.response isKindOfClass:[NSHTTPURLResponse class]]) {
        logRedactedErrorHeaders(u, (NSHTTPURLResponse *)task.response);
      }
      logRedactedGSAResponse(u, sc, body, error);
      if (sc == 401 && [u containsString:@"/setup/account/getPhoto"]) {
        runGetPhoto401Ablation();
      }
    }
  }
  NSValue *v = gOrigDelCompMap[NSStringFromClass([self class])];
  IMP orig = v ? (IMP)v.pointerValue : NULL;
  if (orig) ((void (*)(id, SEL, id, id, id))orig)(self, _cmd, session, task, error);
}

static void hooked_dynDelegateChallenge(
    id self, SEL _cmd, NSURLSession *session, NSURLAuthenticationChallenge *challenge,
    void (^completionHandler)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
  NSString *host = challenge.protectionSpace.host ?: @"";
  NSString *method = challenge.protectionSpace.authenticationMethod ?: @"";
  void (^wrapped)(NSURLSessionAuthChallengeDisposition, NSURLCredential *) =
      ^(NSURLSessionAuthChallengeDisposition disp, NSURLCredential *cred) {
        alog(@"GSA CHALLENGE(sess) host=%@ method=%@ disp=%ld hasCred=%d",
             host, method, (long)disp, cred != nil);
        if (completionHandler) completionHandler(disp, cred);
      };
  NSValue *v = gOrigDelChalMap[NSStringFromClass([self class])];
  IMP orig = v ? (IMP)v.pointerValue : NULL;
  if (orig) ((void (*)(id, SEL, id, id, id))orig)(self, _cmd, session, challenge, wrapped);
}

static void hooked_dynDelegateTaskChallenge(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionTask *task,
    NSURLAuthenticationChallenge *challenge,
    void (^completionHandler)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
  NSString *host = challenge.protectionSpace.host ?: @"";
  NSString *method = challenge.protectionSpace.authenticationMethod ?: @"";
  void (^wrapped)(NSURLSessionAuthChallengeDisposition, NSURLCredential *) =
      ^(NSURLSessionAuthChallengeDisposition disp, NSURLCredential *cred) {
        alog(@"GSA CHALLENGE(task) host=%@ method=%@ disp=%ld hasCred=%d",
             host, method, (long)disp, cred != nil);
        if (completionHandler) completionHandler(disp, cred);
      };
  NSValue *v = gOrigDelTaskChalMap[NSStringFromClass([self class])];
  IMP orig = v ? (IMP)v.pointerValue : NULL;
  if (orig) ((void (*)(id, SEL, id, id, id, id))orig)(self, _cmd, session, task, challenge, wrapped);
}

static void hookDelegateClassIfNeeded(Class cls) {
  if (!cls) return;
  NSString *name = NSStringFromClass(cls);
  if (!name.length) return;
  [gRespLock lock];
  BOOL already = [gHookedDelegates containsObject:name];
  if (!already) [gHookedDelegates addObject:name];
  [gRespLock unlock];
  if (already) return;

  Method mr = class_getInstanceMethod(cls, @selector(URLSession:dataTask:didReceiveResponse:completionHandler:));
  if (mr) {
    IMP o = method_setImplementation(mr, (IMP)hooked_dynDelegateResp);
    gOrigDelRespMap[name] = [NSValue valueWithPointer:(void *)o];
  }
  Method md = class_getInstanceMethod(cls, @selector(URLSession:dataTask:didReceiveData:));
  if (md) {
    IMP o = method_setImplementation(md, (IMP)hooked_dynDelegateData);
    gOrigDelDataMap[name] = [NSValue valueWithPointer:(void *)o];
  }
  Method mc = class_getInstanceMethod(cls, @selector(URLSession:task:didCompleteWithError:));
  if (mc) {
    IMP o = method_setImplementation(mc, (IMP)hooked_dynDelegateComplete);
    gOrigDelCompMap[name] = [NSValue valueWithPointer:(void *)o];
  }
  Method mch = class_getInstanceMethod(cls, @selector(URLSession:didReceiveChallenge:completionHandler:));
  if (mch) {
    IMP o = method_setImplementation(mch, (IMP)hooked_dynDelegateChallenge);
    gOrigDelChalMap[name] = [NSValue valueWithPointer:(void *)o];
  }
  Method mtch = class_getInstanceMethod(cls, @selector(URLSession:task:didReceiveChallenge:completionHandler:));
  if (mtch) {
    IMP o = method_setImplementation(mtch, (IMP)hooked_dynDelegateTaskChallenge);
    gOrigDelTaskChalMap[name] = [NSValue valueWithPointer:(void *)o];
  }
  alog(@"hooked delegate %@ (resp=%d data=%d comp=%d chal=%d tchal=%d)",
       name, mr != NULL, md != NULL, mc != NULL, mch != NULL, mtch != NULL);
}

static id hooked_beginDataTask(
    id self, SEL _cmd, NSURLRequest *request,
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
  NSURL *url = request.URL;
  BOOL track = isGSATrackedURL(url);
  NSString *u = url.absoluteString ?: @"";
  void (^wrapped)(NSData *, NSURLResponse *, NSError *) = completionHandler;
  if (track && completionHandler) {
    wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
      NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
      alog(@"AKURLSession beginDataTask done sc=%ld len=%lu err=%@(%ld) url=%@",
           (long)sc, (unsigned long)data.length, err.domain, (long)err.code, u);
      logRedactedGSAResponse(u, sc, data, err);
      completionHandler(data, resp, err);
    };
  }
  return ((id (*)(id, SEL, id, id))gOrigBeginDataTask)(self, _cmd, request, wrapped);
}

static id hooked_beginAuthDataTask(
    id self, SEL _cmd, NSURLRequest *request, id serviceErrHandler,
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
  NSURL *url = request.URL;
  BOOL track = isGSATrackedURL(url);
  NSString *u = url.absoluteString ?: @"";
  void (^wrapped)(NSData *, NSURLResponse *, NSError *) = completionHandler;
  if (track && completionHandler) {
    wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
      NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
      alog(@"AKURLSession beginAuthDataTask done sc=%ld len=%lu err=%@(%ld) url=%@",
           (long)sc, (unsigned long)data.length, err.domain, (long)err.code, u);
      logRedactedGSAResponse(u, sc, data, err);
      completionHandler(data, resp, err);
    };
  }
  return ((id (*)(id, SEL, id, id, id))gOrigBeginAuthDataTask)(self, _cmd, request, serviceErrHandler, wrapped);
}

static NSURLSessionDataTask *hooked_dataTaskWithReq(NSURLSession *self, SEL _cmd, NSURLRequest *request) {
  if (self == gInternalSession) {
    return ((NSURLSessionDataTask *(*)(id, SEL, id))gOrigDataTaskWithReq)(self, _cmd, request);
  }
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  BOOL track = isGSATrackedURL(aligned.URL) || (aligned.allHTTPHeaderFields[@"X-Apple-I-MD-M"] != nil);
  if (track && self.delegate) {
    hookDelegateClassIfNeeded([self.delegate class]);
  }
  NSURLSessionDataTask *task =
      ((NSURLSessionDataTask *(*)(id, SEL, id))gOrigDataTaskWithReq)(self, _cmd, aligned);
  if (task && track) {
    NSString *u = aligned.URL.absoluteString ?: @"";
    alog(@"AKD HTTP(delegate=%@ tid=%lu) %@ %@",
         NSStringFromClass([self.delegate class]), (unsigned long)task.taskIdentifier,
         aligned.HTTPMethod ?: @"GET", u);
    if (isGSATrackedURL(aligned.URL)) {
      NSString *tkey = taskKeyFor(self, task);
      [gRespLock lock];
      gTaskURLs[tkey] = u;
      gTaskBodies[tkey] = [NSMutableData data];
      gTaskStatus[tkey] = @(0);
      [gRespLock unlock];
    }
  }
  return task;
}

static NSURLSessionUploadTask *hooked_uploadTaskWithReqData(
    NSURLSession *self, SEL _cmd, NSURLRequest *request, NSData *bodyData) {
  if (self == gInternalSession) {
    return ((NSURLSessionUploadTask *(*)(id, SEL, id, id))gOrigUploadTaskWithReqData)(
        self, _cmd, request, bodyData);
  }
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  BOOL track = isGSATrackedURL(aligned.URL) || requestHasAnisetteHeader(aligned.allHTTPHeaderFields);
  if (track && self.delegate) hookDelegateClassIfNeeded([self.delegate class]);
  NSURLSessionUploadTask *task =
      ((NSURLSessionUploadTask *(*)(id, SEL, id, id))gOrigUploadTaskWithReqData)(
          self, _cmd, aligned, bodyData);
  if (task && track) {
    NSString *u = safeURLString(aligned.URL);
    alog(@"HTTP UPLOAD(delegate=%@ tid=%lu) %@ %@",
         NSStringFromClass([self.delegate class]), (unsigned long)task.taskIdentifier,
         aligned.HTTPMethod ?: @"POST", u);
    if (isGSATrackedURL(aligned.URL)) {
      NSString *tkey = taskKeyFor(self, task);
      [gRespLock lock];
      gTaskURLs[tkey] = u;
      gTaskBodies[tkey] = [NSMutableData data];
      gTaskStatus[tkey] = @(0);
      [gRespLock unlock];
    }
  }
  return task;
}

static NSURLSessionUploadTask *hooked_uploadTaskWithReqDataComp(
    NSURLSession *self, SEL _cmd, NSURLRequest *request, NSData *bodyData,
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
  if (self == gInternalSession) {
    return ((NSURLSessionUploadTask *(*)(id, SEL, id, id, id))gOrigUploadTaskWithReqDataComp)(
        self, _cmd, request, bodyData, completionHandler);
  }
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  BOOL logReq = isGSATrackedURL(aligned.URL) || requestHasAnisetteHeader(aligned.allHTTPHeaderFields);
  NSString *u = safeURLString(aligned.URL);
  if (logReq) alog(@"HTTP UPLOAD %@ %@", aligned.HTTPMethod ?: @"POST", u);
  void (^wrapped)(NSData *, NSURLResponse *, NSError *) = completionHandler;
  if (logReq && completionHandler) {
    wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
      NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
      if (isGSATrackedURL(aligned.URL)) {
        if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
          logRedactedErrorHeaders(u, (NSHTTPURLResponse *)resp);
        }
        logRedactedGSAResponse(u, sc, data, err);
      } else {
        alog(@"HTTP UPLOAD RESP %ld %@ len=%lu err=%@", (long)sc, u, (unsigned long)data.length, err.localizedDescription);
      }
      completionHandler(data, resp, err);
    };
  }
  return ((NSURLSessionUploadTask *(*)(id, SEL, id, id, id))gOrigUploadTaskWithReqDataComp)(
      self, _cmd, aligned, bodyData, wrapped);
}

static id hooked_wkLoadRequest(id self, SEL _cmd, NSURLRequest *request) {
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  return ((id (*)(id, SEL, id))gOrigWKLoadRequest)(self, _cmd, aligned);
}

static void hooked_signCommonHeaders(id self, SEL _cmd, NSMutableURLRequest *request) {
  ((void (*)(id, SEL, id))gOrigSignCommonHeaders)(self, _cmd, request);
  alignMutableURLRequestInPlace(request);
}

static void replaceMethodIfPresent(Class cls, const char *selName, IMP newImp) {
  SEL sel = sel_registerName(selName);
  Method m = class_getInstanceMethod(cls, sel);
  if (m) {
    method_setImplementation(m, newImp);
    alog(@"hooked -[%s %s]", class_getName(cls), selName);
  }
}

static IMP gOrigGeneralSpecifiers = NULL;
static BOOL gLoggedGeneralSpecifiers = NO;
static IMP gOrigEstablishSigningSession = NULL;
static IMP gOrigSigningSessionSig = NULL;
static IMP gOrigAbsintheSig = NULL;
static IMP gOrigAbsCtxInit = NULL;
static SEL gAbsCtxInitSel = NULL;
static IMP gOrigAbsCtxKeyEst = NULL;
static IMP gOrigAbsCtxSign = NULL;

static void hooked_establishSigningSessionVoid(id self, SEL _cmd, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *errPtr = error ? error : &localErr;
  ((void (*)(id, SEL, NSError *__autoreleasing *))gOrigEstablishSigningSession)(self, _cmd, errPtr);
  NSError *e = *errPtr;
  alog(@"AASigningSession establishSession(void) done err=%@(%ld) %@",
       e.domain, (long)e.code, e.localizedDescription);
}

static BOOL hooked_establishSigningSessionBool(id self, SEL _cmd, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *errPtr = error ? error : &localErr;
  BOOL ok = ((BOOL (*)(id, SEL, NSError *__autoreleasing *))gOrigEstablishSigningSession)(self, _cmd, errPtr);
  NSError *e = *errPtr;
  alog(@"AASigningSession establishSession(bool)=%d err=%@(%ld) %@",
       (int)ok, e.domain, (long)e.code, e.localizedDescription);
  return ok;
}

static NSData *hooked_signingSessionSig(id self, SEL _cmd, NSData *data) {
  NSData *sig = ((NSData *(*)(id, SEL, id))gOrigSigningSessionSig)(self, _cmd, data);
  alog(@"AASigningSession signatureForData: inLen=%lu sigLen=%lu",
       (unsigned long)data.length, (unsigned long)sig.length);
  return sig;
}

static NSString *formatErrChain(NSError *err) {
  if (!err) return @"(null)";
  NSError *under = err.userInfo[NSUnderlyingErrorKey];
  if ([under isKindOfClass:[NSError class]]) {
    return [NSString stringWithFormat:@"%@(%ld) under=%@(%ld) userInfo=%@ %@",
                                      err.domain, (long)err.code,
                                      under.domain, (long)under.code,
                                      under.userInfo ?: @{},
                                      under.localizedDescription];
  }
  return [NSString stringWithFormat:@"%@(%ld) userInfo=%@ %@",
                                    err.domain, (long)err.code, err.userInfo ?: @{},
                                    err.localizedDescription];
}

static NSString *const kAbsintheRelayConfPath = @"/private/var/idroid/absinthe-relay.conf";

static NSString *loadAbsintheRelayURL(void) {
  static NSString *cachedURL = nil;
  static time_t cachedMtime = -1;
  struct stat st;
  if (stat(kAbsintheRelayConfPath.UTF8String, &st) != 0) {
    cachedURL = nil;
    cachedMtime = -1;
    return nil;
  }
  if (st.st_mtime == cachedMtime) return cachedURL;
  cachedMtime = st.st_mtime;
  cachedURL = nil;
  NSString *txt = [NSString stringWithContentsOfFile:kAbsintheRelayConfPath
                                            encoding:NSUTF8StringEncoding
                                               error:nil];
  for (NSString *raw in [txt componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
    NSString *line = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (line.length == 0 || [line hasPrefix:@"#"]) continue;
    if ([line hasPrefix:@"url="]) line = [line substringFromIndex:4];
    line = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    while ([line hasSuffix:@"/"]) line = [line substringToIndex:line.length - 1];
    if ([line hasPrefix:@"http://"] || [line hasPrefix:@"https://"]) {
      cachedURL = [line copy];
      break;
    }
  }
  return cachedURL;
}

// Plain HTTP/1.1 POST helper for local/LAN http:// Absinthe relays so iOS ATS never blocks
// non-TLS loopback or private-network endpoints.
static NSData *httpPostPlain(NSURL *url, NSData *body, NSInteger *statusOut) {
  if (statusOut) *statusOut = 0;
  NSString *host = url.host;
  if (!host.length) return nil;
  NSInteger port = url.port ? url.port.integerValue : 80;
  NSString *path = url.path.length ? url.path : @"/";
  if (url.query.length) path = [path stringByAppendingFormat:@"?%@", url.query];

  struct addrinfo hints = {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  char portStr[16];
  snprintf(portStr, sizeof portStr, "%ld", (long)port);
  struct addrinfo *res = NULL;
  if (getaddrinfo(host.UTF8String, portStr, &hints, &res) != 0 || !res) return nil;

  int fd = -1;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) continue;
    struct timeval tv = {.tv_sec = 25, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd < 0) return nil;

  NSString *reqHdr = [NSString stringWithFormat:
                                   @"POST %@ HTTP/1.1\r\n"
                                    "Host: %@:%ld\r\n"
                                    "Content-Type: application/octet-stream\r\n"
                                    "Content-Length: %lu\r\n"
                                    "Connection: close\r\n\r\n",
                                   path, host, (long)port, (unsigned long)body.length];
  NSData *hdrData = [reqHdr dataUsingEncoding:NSUTF8StringEncoding];
  BOOL (^writeAll)(const uint8_t *, size_t) = ^BOOL(const uint8_t *p, size_t n) {
    while (n > 0) {
      ssize_t w = write(fd, p, n);
      if (w <= 0) {
        if (w < 0 && errno == EINTR) continue;
        return NO;
      }
      p += w;
      n -= (size_t)w;
    }
    return YES;
  };
  if (!writeAll(hdrData.bytes, hdrData.length) ||
      (body.length > 0 && !writeAll(body.bytes, body.length))) {
    close(fd);
    return nil;
  }

  NSMutableData *raw = [NSMutableData dataWithCapacity:1024];
  uint8_t tmp[4096];
  while (raw.length < 2 * 1024 * 1024) {
    ssize_t r = read(fd, tmp, sizeof tmp);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    [raw appendBytes:tmp length:(NSUInteger)r];
  }
  close(fd);

  NSData *sep = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
  NSRange r = [raw rangeOfData:sep options:0 range:NSMakeRange(0, raw.length)];
  if (r.location == NSNotFound) return nil;
  NSString *head = [[NSString alloc] initWithBytes:raw.bytes length:r.location encoding:NSUTF8StringEncoding];
  NSArray<NSString *> *parts = [[head componentsSeparatedByString:@"\r\n"].firstObject
      componentsSeparatedByString:@" "];
  if (parts.count >= 2 && statusOut) *statusOut = parts[1].integerValue;
  NSUInteger bodyOff = r.location + 4;
  return [raw subdataWithRange:NSMakeRange(bodyOff, raw.length - bodyOff)];
}

static void hooked_absintheSig(id self, SEL _cmd, NSData *data, void (^completion)(NSData *, NSError *)) {
  void (^wrapped)(NSData *, NSError *) = ^(NSData *sig, NSError *err) {
    alog(@"AAAbsintheSigner signatureForData: inLen=%lu sigLen=%lu err=%@",
         (unsigned long)data.length, (unsigned long)sig.length, formatErrChain(err));
    if (completion) completion(sig, err);
  };
  NSString *relayBase = loadAbsintheRelayURL();
  if (relayBase.length > 0 && data.length > 0) {
    NSURL *url = [NSURL URLWithString:[relayBase stringByAppendingString:@"/absinthe/sign"]];
    if (url && [[url.scheme lowercaseString] isEqualToString:@"http"]) {
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
          NSInteger sc = 0;
          NSData *rd = httpPostPlain(url, data, &sc);
          if (sc == 200 && rd.length > 0) {
            alog(@"AAAbsintheSigner relay OK (%@) inLen=%lu sigLen=%lu",
                 relayBase, (unsigned long)data.length, (unsigned long)rd.length);
            if (completion) completion(rd, nil);
            return;
          }
          alog(@"AAAbsintheSigner relay fallback (%@) status=%ld len=%lu",
               relayBase, (long)sc, (unsigned long)rd.length);
          ((void (*)(id, SEL, id, id))gOrigAbsintheSig)(self, _cmd, data, wrapped);
        }
      });
      return;
    }
    if (url) {
      NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
      req.HTTPMethod = @"POST";
      req.timeoutInterval = 25.0;
      [req setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
      req.HTTPBody = data;
      NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      cfg.timeoutIntervalForRequest = 25.0;
      cfg.timeoutIntervalForResource = 30.0;
      NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];
      void (^onResp)(NSData *, NSURLResponse *, NSError *) = ^(NSData *rd, NSURLResponse *resp, NSError *err) {
        NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]]
                           ? [(NSHTTPURLResponse *)resp statusCode]
                           : 0;
        [sess finishTasksAndInvalidate];
        if (sc == 200 && rd.length > 0) {
          alog(@"AAAbsintheSigner relay OK (%@) inLen=%lu sigLen=%lu",
               relayBase, (unsigned long)data.length, (unsigned long)rd.length);
          if (completion) completion(rd, nil);
          return;
        }
        alog(@"AAAbsintheSigner relay fallback (%@) status=%ld len=%lu err=%@",
             relayBase, (long)sc, (unsigned long)rd.length, formatErrChain(err));
        ((void (*)(id, SEL, id, id))gOrigAbsintheSig)(self, _cmd, data, wrapped);
      };
      NSURLSessionDataTask *task = gOrigDataTaskWithReqComp
                                       ? ((id (*)(id, SEL, id, id))gOrigDataTaskWithReqComp)(
                                             sess, @selector(dataTaskWithRequest:completionHandler:),
                                             req, onResp)
                                       : [sess dataTaskWithRequest:req completionHandler:onResp];
      [task resume];
      return;
    }
  }
  ((void (*)(id, SEL, id, id))gOrigAbsintheSig)(self, _cmd, data, wrapped);
}

static id hooked_absCtxInit(id self, SEL _cmd, NSData *cert, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *ep = error ? error : &localErr;
  id res = ((id (*)(id, SEL, id, NSError *__autoreleasing *))gOrigAbsCtxInit)(self, _cmd, cert, ep);
  NSUInteger outLen = [res isKindOfClass:[NSData class]] ? [(NSData *)res length] : 0;
  alog(@"AAAbsintheContext NACInit(%s) certLen=%lu outLen=%lu err=%@",
       sel_getName(_cmd), (unsigned long)cert.length, (unsigned long)outLen, formatErrChain(*ep));
  return res;
}

static void runAbsintheProbeIfRequested(void) {
  static NSString *const kProbeFlag = @"/private/var/idroid/absinthe-probe";
  if (access(kProbeFlag.UTF8String, F_OK) != 0) return;
  unlink(kProbeFlag.UTF8String);
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
    @autoreleasepool {
      sleep(1);
      Class signerCls = NSClassFromString(@"AAAbsintheSigner");
      if (!signerCls) {
        alog(@"absinthe-probe: AAAbsintheSigner not found");
        return;
      }
      SEL sharedSel = NSSelectorFromString(@"sharedSigner");
      id signer = [signerCls respondsToSelector:sharedSel]
                      ? ((id (*)(id, SEL))objc_msgSend)((id)signerCls, sharedSel)
                      : [[signerCls alloc] init];
      NSData *sample = [@"idroid-absinthe-probe" dataUsingEncoding:NSUTF8StringEncoding];
      dispatch_semaphore_t sem = dispatch_semaphore_create(0);
      __block NSUInteger sigLen = 0;
      __block NSError *sigErr = nil;
      void (^cb)(NSData *, NSError *) = ^(NSData *sig, NSError *err) {
        sigLen = sig.length;
        sigErr = err;
        dispatch_semaphore_signal(sem);
      };
      ((void (*)(id, SEL, id, id))objc_msgSend)(
          signer, NSSelectorFromString(@"signatureForData:completion:"), sample, cb);
      dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
      alog(@"absinthe-probe: AAAbsintheSigner done sigLen=%lu err=%@",
           (unsigned long)sigLen, formatErrChain(sigErr));
    }
  });
}

static BOOL hooked_absCtxKeyEst(id self, SEL _cmd, NSData *sessInfo, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *ep = error ? error : &localErr;
  BOOL ok = ((BOOL (*)(id, SEL, id, NSError *__autoreleasing *))gOrigAbsCtxKeyEst)(self, _cmd, sessInfo, ep);
  alog(@"AAAbsintheContext NACKeyEst(R6Xt) infoLen=%lu ok=%d err=%@",
       (unsigned long)sessInfo.length, (int)ok, formatErrChain(*ep));
  return ok;
}

static id hooked_absCtxSign(id self, SEL _cmd, NSData *data, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *ep = error ? error : &localErr;
  id res = ((id (*)(id, SEL, id, NSError *__autoreleasing *))gOrigAbsCtxSign)(self, _cmd, data, ep);
  NSUInteger outLen = [res isKindOfClass:[NSData class]] ? [(NSData *)res length] : 0;
  alog(@"AAAbsintheContext NACSign(cao1) inLen=%lu sigLen=%lu err=%@",
       (unsigned long)data.length, (unsigned long)outLen, formatErrChain(*ep));
  return res;
}

static id hooked_generalSpecifiers(id self, SEL _cmd) {
  id res = ((id (*)(id, SEL))gOrigGeneralSpecifiers)(self, _cmd);
  if (!gLoggedGeneralSpecifiers) {
    gLoggedGeneralSpecifiers = YES;
    NSUInteger cnt = [res isKindOfClass:[NSArray class]] ? [(NSArray *)res count] : 0;
    SEL nameSel = NSSelectorFromString(@"name");
    NSMutableArray *names = [NSMutableArray array];
    if ([res isKindOfClass:[NSArray class]]) {
      for (id sp in (NSArray *)res) {
        if ([sp respondsToSelector:nameSel]) {
          id nm = ((id (*)(id, SEL))objc_msgSend)(sp, nameSel);
          if ([nm isKindOfClass:[NSString class]] && [(NSString *)nm length] > 0) {
            [names addObject:nm];
          }
        }
      }
    }
    alog(@"prefs diag: -[PSGGeneralController specifiers] count=%lu tail=%@",
         (unsigned long)cnt,
         names.count > 6 ? [[names subarrayWithRange:NSMakeRange(names.count - 6, 6)] componentsJoinedByString:@","]
                         : [names componentsJoinedByString:@","]);
  }
  return res;
}

__attribute__((constructor))
static void idroid_anisette_init(void) {
  @autoreleasepool {
    gProcName = [[NSProcessInfo processInfo].processName copy] ?: @"?";
    Class nativeCls = NSClassFromString(@"AKNativeAnisetteService");
    gIsProvider = (nativeCls != nil);

    loadConfig();
    if (!gEnabled) return;

    gLock = [[NSLock alloc] init];
    gRespLock = [[NSLock alloc] init];
    gTaskBodies = [NSMutableDictionary dictionary];
    gTaskStatus = [NSMutableDictionary dictionary];
    gTaskURLs = [NSMutableDictionary dictionary];
    gHookedDelegates = [NSMutableSet set];
    gOrigDelRespMap = [NSMutableDictionary dictionary];
    gOrigDelDataMap = [NSMutableDictionary dictionary];
    gOrigDelCompMap = [NSMutableDictionary dictionary];
    gOrigDelChalMap = [NSMutableDictionary dictionary];
    gOrigDelTaskChalMap = [NSMutableDictionary dictionary];

    Class sessCls = [NSURLSession class];
    if (gIsProvider) {
      NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      cfg.timeoutIntervalForRequest = 15.0;
      cfg.timeoutIntervalForResource = 30.0;
      gInternalSession = [NSURLSession sessionWithConfiguration:cfg];
      if (gInternalSession) sessCls = [gInternalSession class];

      // Ensure non-secret client alignment metadata is published immediately for client processes.
      NSDictionary *existing = loadPersistedV3State();
      if (existing) writePublicMetaFromState(existing);

      alog(@"idroid-anisette loaded in %@ (provider) server=%@", gProcName, gServerURL);

      replaceMethodIfPresent(nativeCls, "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
                             (IMP)hooked_fetchAnisette);
      replaceMethodIfPresent(nativeCls, "legacyAnisetteDataForDSID:withCompletion:",
                             (IMP)hooked_legacyAnisette);
      replaceMethodIfPresent(nativeCls, "_tq_anisetteDataForDSID:withError:",
                             (IMP)hooked_tqAnisetteForDSID);
      replaceMethodIfPresent(nativeCls, "_tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:",
                             (IMP)hooked_tqAnisetteLastDSID);
      replaceMethodIfPresent(nativeCls, "provisionAnisetteWithCompletion:",
                             (IMP)hooked_provisionAnisette);
      replaceMethodIfPresent(nativeCls, "syncAnisetteWithSIMData:completion:",
                             (IMP)hooked_syncAnisette);
      replaceMethodIfPresent(nativeCls, "eraseAnisetteWithCompletion:",
                             (IMP)hooked_eraseAnisette);

      Class pushCls = NSClassFromString(@"AKAppleIDPushHelperService");
      if (pushCls) {
        replaceMethodIfPresent(pushCls, "publicAPSTokenString", (IMP)hooked_publicAPSTokenString);
      }
    } else {
      NSURLSession *shared = [NSURLSession sharedSession];
      if (shared) sessCls = [shared class];
      alog(@"idroid-anisette loaded in %@ (client)", gProcName);
      if ([gProcName isEqualToString:@"Preferences"]) {
        Class c1 = NSClassFromString(@"PSUIPrefsListController");
        Class c2 = NSClassFromString(@"PrefsListController");
        Class c3 = NSClassFromString(@"PSGGeneralController");
        Class psSpec = NSClassFromString(@"PSSpecifier");
        BOOL hasLibPrefs = psSpec && [psSpec respondsToSelector:NSSelectorFromString(@"environmentPassesPreferenceLoaderFilter:")];
        SEL specSel = NSSelectorFromString(@"specifiers");
        Method mg = c3 ? class_getInstanceMethod(c3, specSel) : NULL;
        Dl_info dli = {};
        if (mg) dladdr((void *)method_getImplementation(mg), &dli);
        alog(@"prefs diag: PSUI=%d PrefsList=%d PSGGeneral=%d libprefs=%d specImp=%s",
             c1 != nil, c2 != nil, c3 != nil, hasLibPrefs, dli.dli_fname ?: "(null)");
        if (mg) {
          gOrigGeneralSpecifiers = method_setImplementation(mg, (IMP)hooked_generalSpecifiers);
        }
      }
    }

    // NSURLSession is a class cluster (__NSURLSessionLocal); swizzle the concrete class.
    Method m1 = class_getInstanceMethod(sessCls, @selector(dataTaskWithRequest:completionHandler:));
    if (m1) gOrigDataTaskWithReqComp = method_setImplementation(m1, (IMP)hooked_dataTaskWithReqComp);
    Method m2 = class_getInstanceMethod(sessCls, @selector(dataTaskWithRequest:));
    if (m2) gOrigDataTaskWithReq = method_setImplementation(m2, (IMP)hooked_dataTaskWithReq);
    Method m3 = class_getInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:));
    if (m3) gOrigUploadTaskWithReqData = method_setImplementation(m3, (IMP)hooked_uploadTaskWithReqData);
    Method m4 = class_getInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:completionHandler:));
    if (m4) gOrigUploadTaskWithReqDataComp = method_setImplementation(m4, (IMP)hooked_uploadTaskWithReqDataComp);

    Class akUrlSess = NSClassFromString(@"AKURLSession");
    if (akUrlSess) {
      hookDelegateClassIfNeeded(akUrlSess);
      Method mb = class_getInstanceMethod(
          akUrlSess, @selector(beginDataTaskWithRequest:completionHandler:));
      if (mb) gOrigBeginDataTask = method_setImplementation(mb, (IMP)hooked_beginDataTask);
      Method mba = class_getInstanceMethod(
          akUrlSess,
          @selector(beginAuthenticationDataTaskWithRequest:serviceErrorHandler:completionHandler:));
      if (mba) gOrigBeginAuthDataTask = method_setImplementation(mba, (IMP)hooked_beginAuthDataTask);
    }

    Class wkCls = NSClassFromString(@"WKWebView");
    if (wkCls) {
      Method mwk = class_getInstanceMethod(wkCls, @selector(loadRequest:));
      if (mwk) gOrigWKLoadRequest = method_setImplementation(mwk, (IMP)hooked_wkLoadRequest);
    }

    Class rldCls = NSClassFromString(@"AKAppleIDServerResourceLoadDelegate");
    if (rldCls) {
      Method ms = class_getInstanceMethod(rldCls, @selector(signRequestWithCommonHeaders:));
      if (ms) {
        gOrigSignCommonHeaders = method_setImplementation(ms, (IMP)hooked_signCommonHeaders);
        alog(@"hooked -[AKAppleIDServerResourceLoadDelegate signRequestWithCommonHeaders:]");
      }
    }

    Class ssCls = NSClassFromString(@"AASigningSession");
    if (ssCls) {
      Method me = class_getInstanceMethod(ssCls, NSSelectorFromString(@"establishSessionWithError:"));
      if (me) {
        char *retType = method_copyReturnType(me);
        if (retType && (retType[0] == 'v')) {
          gOrigEstablishSigningSession = method_setImplementation(me, (IMP)hooked_establishSigningSessionVoid);
          alog(@"hooked -[AASigningSession establishSessionWithError:] (void)");
        } else if (retType && (retType[0] == 'B' || retType[0] == 'c')) {
          gOrigEstablishSigningSession = method_setImplementation(me, (IMP)hooked_establishSigningSessionBool);
          alog(@"hooked -[AASigningSession establishSessionWithError:] (BOOL)");
        } else {
          alog(@"AASigningSession establishSessionWithError: retType=%s (unhooked)", retType ?: "?");
        }
        free(retType);
      }
      Method msig = class_getInstanceMethod(ssCls, NSSelectorFromString(@"signatureForData:"));
      if (msig) {
        gOrigSigningSessionSig = method_setImplementation(msig, (IMP)hooked_signingSessionSig);
        alog(@"hooked -[AASigningSession signatureForData:]");
      }
    }
    Class abCls = NSClassFromString(@"AAAbsintheSigner");
    if (abCls) {
      Method ma = class_getInstanceMethod(abCls, NSSelectorFromString(@"signatureForData:completion:"));
      if (ma) {
        gOrigAbsintheSig = method_setImplementation(ma, (IMP)hooked_absintheSig);
        alog(@"hooked -[AAAbsintheSigner signatureForData:completion:]");
      }
    }
    Class ctxCls = NSClassFromString(@"AAAbsintheContext");
    if (ctxCls) {
      unsigned int mcnt = 0;
      Method *mlist = class_copyMethodList(ctxCls, &mcnt);
      NSMutableArray<NSString *> *mnames = [NSMutableArray array];
      for (unsigned int i = 0; i < mcnt; ++i) {
        SEL s = method_getName(mlist[i]);
        const char *sn = sel_getName(s);
        const char *enc = method_getTypeEncoding(mlist[i]);
        [mnames addObject:[NSString stringWithFormat:@"%s(%s)", sn, enc ?: "?"]];
        // Discover NACInit dynamically across iOS versions (takes (NSData*, NSError**) -> NSData*).
        if (!gOrigAbsCtxInit && strcmp(sn, "cao1NI5PNJBn:error:") != 0 &&
            strstr(sn, ":error:") != NULL && method_getNumberOfArguments(mlist[i]) == 4) {
          char *rt = method_copyReturnType(mlist[i]);
          if (rt && rt[0] == '@') {
            gAbsCtxInitSel = s;
            gOrigAbsCtxInit = method_setImplementation(mlist[i], (IMP)hooked_absCtxInit);
            alog(@"hooked -[AAAbsintheContext %s] (NACInit)", sn);
          }
          free(rt);
        }
      }
      free(mlist);
      alog(@"AAAbsintheContext methods(%u): %@", mcnt, [mnames componentsJoinedByString:@", "]);
      Method mKey = class_getInstanceMethod(ctxCls, NSSelectorFromString(@"R6XtwiyjL3q2:error:"));
      if (mKey) {
        char *rt = method_copyReturnType(mKey);
        if (rt && (rt[0] == 'B' || rt[0] == 'c')) {
          gOrigAbsCtxKeyEst = method_setImplementation(mKey, (IMP)hooked_absCtxKeyEst);
          alog(@"hooked -[AAAbsintheContext R6XtwiyjL3q2:error:]");
        }
        free(rt);
      }
      Method mSign = class_getInstanceMethod(ctxCls, NSSelectorFromString(@"cao1NI5PNJBn:error:"));
      if (mSign) {
        char *rt = method_copyReturnType(mSign);
        if (rt && rt[0] == '@') {
          gOrigAbsCtxSign = method_setImplementation(mSign, (IMP)hooked_absCtxSign);
          alog(@"hooked -[AAAbsintheContext cao1NI5PNJBn:error:]");
        }
        free(rt);
      }
      if ([gProcName isEqualToString:@"Preferences"]) {
        runAbsintheProbeIfRequested();
      }
    }
  }
}
