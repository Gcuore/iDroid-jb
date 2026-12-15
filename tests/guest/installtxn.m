// SPDX-License-Identifier: GPL-3.0-or-later
// xcrun --sdk macosx clang -fobjc-arc -framework Foundation tests/guest/installtxn.m -o /tmp/txn && /tmp/txn
#import "../../guest/installer/install_transaction.h"
#import "../../guest/installer/install_registration.h"
#import "../../guest/installer/jb_sync.h"
#include <assert.h>

static void makeDir(NSString *s) {
  assert([NSFileManager.defaultManager createDirectoryAtPath:s withIntermediateDirectories:YES attributes:nil error:nil]);
}
static NSString *at(NSString *path, NSString *leaf) { return [path stringByAppendingPathComponent:leaf]; }
static void exercise(int mode, BOOL renamed) {
  NSString *root = at(NSTemporaryDirectory(),NSUUID.UUID.UUIDString);
  NSString *entry = at(root,@"inbox/job"), *dir = at(root,@"application/UUID");
  NSString *old = at(dir,@"Original.app"), *data = at(root,@"Documents/data");
  NSString *next = renamed ? @"New.app" : @"Original.app";
  NSString *src = at(at(entry,@"input/Payload"),next), *dest = at(dir,next), *backup = at(entry,@".previous");
  makeDir(at(src,@"v2")); makeDir(data); makeDir(dir);
  if (mode != 5) {
    makeDir(at(old,@"v1"));
    NSDictionary *previous = @{@"CFBundleIdentifier":@"local.example", @"CFBundleVersion":@"1"};
    NSData *oldXML = [NSPropertyListSerialization dataWithPropertyList:previous format:NSPropertyListXMLFormat_v1_0
                                                              options:0 error:nil];
    assert([oldXML writeToFile:at(old,@"Info.plist") atomically:YES]);
  }
  NSDictionary *info = @{@"CFBundleIdentifier":@"local.example", @"CFBundleVersion":@"2"};
  NSData *xml = [NSPropertyListSerialization dataWithPropertyList:info format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
  assert([xml writeToFile:at(src,@"Info.plist") atomically:YES]);
  NSDictionary *parsed = installDictionary(at(src,@"Info.plist"));
  assert([parsed isEqual:info]);
  __block NSString *stage;
  __block BOOL rollback = NO;
  NSString *why = nil;
  @try {
    why = replaceInstall(entry,dir,@"local.example",next,mode != 5 && mode != 9,parsed,
                         ^BOOL(NSString *ident, NSString *path, BOOL required, NSDictionary *metadata){
      if ([stage isEqual:@"registering"]) {
        assert([metadata isEqual:info]);
        assert(required && [path isEqual:dest] && realDirectory(at(dest,@"v2")));
        if (mode == 4) @throw @"stop";
        if (mode == 8) return matchesInstallRecord(dest, @"2", old, renamed ? @"2" : @"1");
        return mode == 0 && matchesInstallRecord(dest, metadata[@"CFBundleVersion"], dest, @"2");
      }
      assert(required == (mode != 5 && mode != 9));
      assert(mode == 5 ? path == nil : [path isEqual:old]);
      assert(mode == 5 ? !metadata : [metadata[@"CFBundleVersion"] isEqual:@"1"]);
      rollback = YES;
      return mode != 6;
    },^(NSString *state, NSString *error){
      stage = state;
      if ([state isEqual:@"moving"]) {
        if (mode == 1) assert(moveAside(src,at(entry,@"lost")));
        if (mode == 2) @throw @"stop";
        if (mode == 3) { assert(moveAside(old,backup)); @throw @"stop"; }
      }
    });
  } @catch (NSString *interruption) {
    assert(mode >= 2 && mode <= 4);
  }
  NSDictionary *j = installDictionary(at(entry,@".install.plist"));
  assert(j && realDirectory(data));
  if (mode == 0) {
    assert(!why && regularMarker(at(entry,@".committed")) && realDirectory(at(dest,@"v2")));
    assert(realDirectory(at(backup,@"v1")) && !rollback);
    assert(!restoreInstall(entry,j,dir,^BOOL(NSString *ident, NSString *path, BOOL required, NSDictionary *metadata){
        assert(required == (mode != 5 && mode != 9));
        return YES;
      }));
    assert(realDirectory(at(dest,@"v2")));
  } else {
    assert(!regularMarker(at(entry,@".committed")));
    if (mode == 1 || mode >= 5) {
      assert(why && rollback);
      assert(regularMarker(at(entry,@".rolled-back")) == (mode != 6));
      assert([stage isEqual:(mode == 5 ? @"failed" : mode == 6 ? @"recovery" : @"restored")]);
    }
    for (int i=0; i<2; i++) {
      assert(restoreInstall(entry,j,dir,^BOOL(NSString *ident, NSString *path, BOOL required, NSDictionary *metadata){
        assert(required == (mode != 5 && mode != 9));
        assert(mode == 5 ? !metadata : [metadata[@"CFBundleVersion"] isEqual:@"1"]);
        return YES;
      }));
      if (mode == 5) assert(absent(dest));
      else assert(realDirectory(at(old,@"v1")));
      assert(absent(backup) && realDirectory(data));
    }
  }
  assert([NSFileManager.defaultManager removeItemAtPath:root error:nil]);
}


static void writeBundle(NSString *appDir, NSString *bid, NSString *exe, NSString *ver, NSString *payload) {
  makeDir(appDir);
  NSDictionary *info = @{
    @"CFBundleIdentifier" : bid,
    @"CFBundleExecutable" : exe,
    @"CFBundleVersion" : ver,
  };
  NSData *xml = [NSPropertyListSerialization dataWithPropertyList:info
                                                           format:NSPropertyListXMLFormat_v1_0
                                                          options:0
                                                            error:nil];
  assert([xml writeToFile:at(appDir, @"Info.plist") atomically:YES]);
  assert([[payload dataUsingEncoding:NSUTF8StringEncoding] writeToFile:at(appDir, exe) atomically:YES]);
  chmod(at(appDir, exe).fileSystemRepresentation, 0755);
}

static void exerciseJBSync(void) {
  NSFileManager *fm = NSFileManager.defaultManager;
  NSString *root = at(NSTemporaryDirectory(), NSUUID.UUID.UUIDString);
  NSString *jbApps = at(root, @"jb/Applications");
  NSString *containers = at(root, @"containers");
  NSString *tracking = at(root, @"idroid/jb-apps.plist");
  NSString *pkgClient = at(root, @"libexec/idroid-pkgclient");
  makeDir(jbApps);
  makeDir(containers);
  makeDir(pkgClient.stringByDeletingLastPathComponent);
  assert([[@"pkgclient-v1" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:pkgClient atomically:YES]);

  JBContainerLookup lookup = ^NSURL *(NSString *bid, NSError **err) {
    (void)err;
    NSString *dir = at(containers, bid);
    makeDir(dir);
    return [NSURL fileURLWithPath:dir];
  };

  // 1. Initial Sileo install: staged parent directory must end in ".app" for main-app entitlements,
  //    and giveMeRoot must match pkgClient.
  writeBundle(at(jbApps, @"Sileo.app"), @"org.coolstar.SileoStore", @"Sileo", @"1", @"sileo-bin-v1");
  __block BOOL sawAppExtensionOnStage = NO;
  __block NSMutableSet<NSString *> *registered = [NSMutableSet set];
  syncJailbreakApps(
      jbApps, tracking, pkgClient, lookup,
      ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
        (void)cache;
        if ([binPath.lastPathComponent isEqualToString:@"Sileo"]) {
          assert([binPath.stringByDeletingLastPathComponent.pathExtension isEqualToString:@"app"]);
          sawAppExtensionOnStage = YES;
        }
        return ADHOC_SIGN_SIGNED;
      },
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)info;
        if (required && expected) [registered addObject:bid];
        else [registered removeObject:bid];
        return YES;
      },
      ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
        (void)expected;
        (void)info;
        return [registered containsObject:bid];
      });
  assert(sawAppExtensionOnStage);
  NSString *sileoInstalled = at(at(containers, @"org.coolstar.SileoStore"), @"Sileo.app");
  assert(realDirectory(sileoInstalled));
  assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"giveMeRoot")
                                    encoding:NSUTF8StringEncoding
                                       error:nil] isEqualToString:@"pkgclient-v1"]);

  // 2. ADHOC_SIGN_ERROR during an upgrade aborts staging and preserves the working v1 bundle.
  writeBundle(at(jbApps, @"Sileo.app"), @"org.coolstar.SileoStore", @"Sileo", @"2", @"sileo-bin-v2-longer");
  syncJailbreakApps(
      jbApps, tracking, pkgClient, lookup,
      ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
        (void)binPath;
        (void)cache;
        return ADHOC_SIGN_ERROR;
      },
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)bid; (void)expected; (void)required; (void)info;
        return YES;
      },
      ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
        (void)bid; (void)expected; (void)info;
        return YES;
      });
  assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"Sileo")
                                    encoding:NSUTF8StringEncoding
                                       error:nil] isEqualToString:@"sileo-bin-v1"]);

  // 3. Missing giveMeRoot source during Sileo upgrade aborts staging and preserves v1.
  syncJailbreakApps(
      jbApps, tracking, at(root, @"libexec/missing-client"), lookup,
      ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
        (void)binPath; (void)cache;
        return ADHOC_SIGN_SIGNED;
      },
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)bid; (void)expected; (void)required; (void)info;
        return YES;
      },
      ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
        (void)bid; (void)expected; (void)info;
        return YES;
      });
  assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"Sileo")
                                    encoding:NSUTF8StringEncoding
                                       error:nil] isEqualToString:@"sileo-bin-v1"]);

  // 4. Registration failure rolls back to .jb-backup and re-registers v1.
  __block BOOL restoredV1 = NO;
  syncJailbreakApps(
      jbApps, tracking, pkgClient, lookup,
      ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
        (void)binPath; (void)cache;
        return ADHOC_SIGN_SIGNED;
      },
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)bid;
        if (required && [info[@"CFBundleVersion"] isEqualToString:@"2"]) return NO;
        if (required && [expected isEqualToString:sileoInstalled] &&
            [info[@"CFBundleVersion"] isEqualToString:@"1"]) {
          restoredV1 = YES;
          return YES;
        }
        return NO;
      },
      ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
        (void)bid; (void)expected; (void)info;
        return YES;
      });
  assert(restoredV1);
  assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"Sileo")
                                    encoding:NSUTF8StringEncoding
                                       error:nil] isEqualToString:@"sileo-bin-v1"]);

  // 5. Failed directory enumeration (chmod 0000 on jbApps when non-root) or corrupted Info.plist
  //    must NOT uninstall an existing app whose source directory is still present (not ENOENT).
  assert([@"corrupt-not-plist" writeToFile:at(at(jbApps, @"Sileo.app"), @"Info.plist")
                                atomically:YES
                                  encoding:NSUTF8StringEncoding
                                     error:nil]);
  syncJailbreakApps(
      jbApps, tracking, pkgClient, lookup,
      ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
        (void)binPath; (void)cache;
        return ADHOC_SIGN_SIGNED;
      },
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)bid; (void)expected; (void)required; (void)info;
        return YES;
      },
      ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
        (void)bid; (void)expected; (void)info;
        return YES;
      });
  assert(realDirectory(sileoInstalled));
  if (geteuid() != 0) {
    chmod(jbApps.fileSystemRepresentation, 0000);
    syncJailbreakApps(jbApps, tracking, pkgClient, lookup, nil, nil, nil);
    chmod(jbApps.fileSystemRepresentation, 0755);
    assert(realDirectory(sileoInstalled));
  }

  // 5b. Failed .jb-backup creation during a same-name upgrade must NOT delete the working app!
  writeBundle(at(jbApps, @"Sileo.app"), @"org.coolstar.SileoStore", @"Sileo", @"2", @"sileo-bin-v2-longer");
  if (geteuid() != 0) {
    // Make container read-only after staging by placing an unremovable file inside a pre-existing
    // read-only .jb-backup directory so removeItemAtPath & createDirectoryAtPath fail.
    NSString *sileoContainer = at(containers, @"org.coolstar.SileoStore");
    NSString *lockedBackup = at(sileoContainer, @".jb-backup");
    makeDir(lockedBackup);
    assert([@"pin" writeToFile:at(lockedBackup, @"pinned") atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    chmod(lockedBackup.fileSystemRepresentation, 0500);
    syncJailbreakApps(
        jbApps, tracking, pkgClient, lookup,
        ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
          (void)binPath; (void)cache;
          return ADHOC_SIGN_SIGNED;
        },
        ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
          (void)bid; (void)expected; (void)required; (void)info;
          return YES;
        },
        ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
          (void)bid; (void)expected; (void)info;
          return NO;
        });
    chmod(lockedBackup.fileSystemRepresentation, 0755);
    [fm removeItemAtPath:lockedBackup error:nil];
    assert(realDirectory(sileoInstalled));
    assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"Sileo")
                                      encoding:NSUTF8StringEncoding
                                         error:nil] isEqualToString:@"sileo-bin-v1"]);
  }

  // 5c. Disabling Sileo (enabled = NO) unregisters the Home Screen bundle copy while keeping
  //     /var/jb/Applications/Sileo.app intact, and re-enabling (enabled = YES) re-registers it.
  writeBundle(at(jbApps, @"Sileo.app"), @"org.coolstar.SileoStore", @"Sileo", @"1", @"sileo-bin-v1");
  syncJailbreakAppsWithEnabled(
      jbApps, tracking, pkgClient, NO, lookup, nil,
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)info;
        if (!required && !expected) [registered removeObject:bid];
        return YES;
      },
      nil);
  assert(absent(sileoInstalled));
  assert(realDirectory(at(jbApps, @"Sileo.app")));
  assert(![registered containsObject:@"org.coolstar.SileoStore"]);
  syncJailbreakAppsWithEnabled(
      jbApps, tracking, pkgClient, YES, lookup,
      ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
        (void)binPath; (void)cache;
        return ADHOC_SIGN_SIGNED;
      },
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)info;
        if (required && expected) [registered addObject:bid];
        return YES;
      },
      ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
        (void)expected; (void)info;
        return [registered containsObject:bid];
      });
  assert(realDirectory(sileoInstalled));
  assert([registered containsObject:@"org.coolstar.SileoStore"]);

  // 6. Genuine ENOENT removal unregisters and deletes the container bundle copy.
  assert([fm removeItemAtPath:at(jbApps, @"Sileo.app") error:nil]);
  syncJailbreakApps(
      jbApps, tracking, pkgClient, lookup, nil,
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)info;
        assert([bid isEqualToString:@"org.coolstar.SileoStore"] && !expected && !required);
        [registered removeObject:bid];
        return YES;
      },
      nil);
  assert(absent(sileoInstalled));
  assert(![registered containsObject:@"org.coolstar.SileoStore"]);
  assert([fm removeItemAtPath:root error:nil]);
}

int main(void) {
  @autoreleasepool {
    NSString *root = at(NSTemporaryDirectory(),NSUUID.UUID.UUIDString);
    NSString *drop = at(root,@"drop"), *claim = at(root,@"claim");
    makeDir(at(drop,@"Payload"));
    assert(markInstall(drop,@".install.plist") && markInstall(drop,@".committed"));
    assert(claimInstall(drop,claim) && absent(drop) && realDirectory(at(claim,@"input/Payload")));
    assert(absent(at(claim,@".install.plist")) && absent(at(claim,@".committed")));
    makeDir(drop);
    assert(!claimInstall(drop,claim) && realDirectory(drop));
    assert([NSFileManager.defaultManager removeItemAtPath:root error:nil]);
    for (int i=0;i<=9;i++) { exercise(i,NO); exercise(i,YES); }
    assert(!appName(@"../escape.app") && !appName(@"/foo.app") && !appName(@".app"));
    exerciseJBSync();
    puts("20 install cases, JB app sync rollback/scan checks, plus isolated inbox state passed");
    puts("done");
  }
  return 0;
}
