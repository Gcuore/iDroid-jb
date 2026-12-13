// SPDX-License-Identifier: GPL-3.0-or-later

// Bridges Android's GPS/network location fixes (written atomically by LocationLink.java
// to /private/var/idroid/location.bin) into iOS's locationd via CoreLocation's
// CLSimulationManager (entitled with com.apple.locationd.simulation).
#import <CoreLocation/CoreLocation.h>
#import <Foundation/Foundation.h>
#import <errno.h>
#import <fcntl.h>
#import <stdint.h>
#import <stdio.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

static const char* kLocationPath = "/private/var/idroid/location.bin";
static const uint32_t kLocationMagic = 0x49444C4Fu;  // "IDLO"
static const uint32_t kLocationVersion = 1u;

struct __attribute__((packed)) HostLocationFix {
  uint32_t magic;
  uint32_t version;
  uint64_t seq;
  double latitude;
  double longitude;
  double altitude;
  double horizontalAccuracy;
  double verticalAccuracy;
  double speed;
  double course;
  double timestamp;
};

@protocol IDroidCLSimulationManager <NSObject>
@property(nonatomic) uint8_t locationDeliveryBehavior;
@property(nonatomic) uint8_t locationRepeatBehavior;
- (void)clearSimulatedLocations;
- (void)appendSimulatedLocation:(CLLocation*)location;
- (void)startLocationSimulation;
- (void)stopLocationSimulation;
- (void)flush;
@end

static int read_fix(struct HostLocationFix* out) {
  int fd = open(kLocationPath, O_RDONLY);
  if (fd < 0) return -1;
  uint8_t buf[sizeof(*out)];
  ssize_t got = 0;
  while (got < (ssize_t)sizeof(buf)) {
    ssize_t n = read(fd, buf + got, sizeof(buf) - (size_t)got);
    if (n < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return -1;
    }
    if (n == 0) break;
    got += n;
  }
  close(fd);
  if (got != (ssize_t)sizeof(buf)) return -1;
  memcpy(out, buf, sizeof(*out));
  if (out->magic != kLocationMagic || out->version != kLocationVersion) return -1;
  if (out->horizontalAccuracy < 0.0) return -1;
  return 0;
}

static id<IDroidCLSimulationManager> make_manager(void) {
  Class cls = NSClassFromString(@"CLSimulationManager");
  if (!cls) {
    fprintf(stderr, "idroid-locationd: CLSimulationManager class not found\n");
    return nil;
  }
  id<IDroidCLSimulationManager> mgr = [[cls alloc] init];
  if (!mgr) {
    fprintf(stderr, "idroid-locationd: failed to allocate CLSimulationManager\n");
    return nil;
  }
  if ([mgr respondsToSelector:@selector(setLocationDeliveryBehavior:)]) {
    // 2 = CLSimulationLocationDeliveryBehaviorImmediate
    mgr.locationDeliveryBehavior = 2;
  }
  if ([mgr respondsToSelector:@selector(setLocationRepeatBehavior:)]) {
    // 0 = CLSimulationLocationRepeatBehaviorNone (hold last reported fix)
    mgr.locationRepeatBehavior = 0;
  }
  return mgr;
}

int main(void) {
  @autoreleasepool {
    id<IDroidCLSimulationManager> mgr = make_manager();
    if (!mgr) return 1;

    uint64_t last_seq = 0;
    BOOL started = NO;
    BOOL logged_first = NO;

    for (;;) {
      @autoreleasepool {
        struct stat st;
        if (stat(kLocationPath, &st) == 0 && st.st_size == (off_t)sizeof(struct HostLocationFix)) {
          struct HostLocationFix fix;
          if (read_fix(&fix) == 0 && fix.seq != 0 && fix.seq != last_seq) {
            CLLocationCoordinate2D coord = CLLocationCoordinate2DMake(fix.latitude, fix.longitude);
            if (CLLocationCoordinate2DIsValid(coord)) {
              NSDate* ts = fix.timestamp > 0.0
                               ? [NSDate dateWithTimeIntervalSince1970:fix.timestamp]
                               : [NSDate date];
              CLLocation* loc = [[CLLocation alloc]
                  initWithCoordinate:coord
                            altitude:fix.altitude
                  horizontalAccuracy:fix.horizontalAccuracy
                    verticalAccuracy:fix.verticalAccuracy
                              course:fix.course
                               speed:fix.speed
                           timestamp:ts];
              if (loc) {
                if ([mgr respondsToSelector:@selector(clearSimulatedLocations)]) {
                  [mgr clearSimulatedLocations];
                }
                if ([mgr respondsToSelector:@selector(appendSimulatedLocation:)]) {
                  [mgr appendSimulatedLocation:loc];
                }
                if (!started && [mgr respondsToSelector:@selector(startLocationSimulation)]) {
                  [mgr startLocationSimulation];
                  started = YES;
                }
                if ([mgr respondsToSelector:@selector(flush)]) {
                  [mgr flush];
                }
                last_seq = fix.seq;
                if (!logged_first) {
                  fprintf(stderr,
                          "idroid-locationd: published fix seq=%llu lat=%.6f lon=%.6f acc=%.1fm\n",
                          (unsigned long long)fix.seq, fix.latitude, fix.longitude,
                          fix.horizontalAccuracy);
                  logged_first = YES;
                }
              }
            }
          }
        }
      }
      usleep(1000000);  // 1s poll; atomic rename in /private/var/idroid/location.bin
    }
  }
  return 0;
}
