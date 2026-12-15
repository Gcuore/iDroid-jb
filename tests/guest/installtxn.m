// SPDX-License-Identifier: GPL-3.0-or-later
// xcrun --sdk macosx clang -fobjc-arc -framework Foundation tests/guest/installtxn.m -o /tmp/txn && /tmp/txn
#import "../../guest/installer/install_transaction.h"
#import "../../guest/installer/install_registration.h"
#import "../../guest/installer/jb_sync.h"
#include <assert.h>

static void makeDir(NSString *s) {
  assert([NSFileManager.defaultManager createDirectoryAtPath:s withIntermediateDirectories:YES
                                                  attributes:nil error:nil]);
}
static NSString *at(NSString *a, NSString *b) { return [a stringByAppendingPathComponent:b]; }

static void exercise(int mode, BOOL renamed) {
  NSString *root = at(NSTemporaryDirectory(), NSUUID.UUID.UUIDString);
  NSString *inbox = at(root, @"inbox"), *jobs = at(root, @"tx"), *container = at(root, @"UUID");
  makeDir(inbox); makeDir(jobs); makeDir(container);
  BOOL upgrade = mode < 5;
  NSString *oldName = renamed ? @"Old.app" : @"Demo.app";
  if (upgrade) {
    makeDir(at(container, oldName));
    assert([@"v1" writeToFile:at(at(container, oldName), @"mark") atomically:YES
                     encoding:NSUTF8StringEncoding error:nil]);
    assert([@{@"CFBundleIdentifier":@"dev.test.demo"}
        writeToFile:at(at(container, oldName), @"Info.plist") atomically:YES]);
  }
  NSString *drop = at(inbox, @"a.d");
  makeDir(at(drop, @"Payload/Demo.app"));
  assert([@"v2" writeToFile:at(drop, @"Payload/Demo.app/mark") atomically:YES
                   encoding:NSUTF8StringEncoding error:nil]);
  assert([@"bad" writeToFile:at(drop, @".committed") atomically:YES
                    encoding:NSUTF8StringEncoding error:nil]);
  NSString *entry = at(jobs, @"1");
  assert(claimInstall(drop, entry));
  assert(absent(at(entry, @".committed")));  // drop files stay under input/

  __block int calls = 0;
  __block NSString *registeredAt = upgrade ? at(container, oldName) : nil;
  __block NSDictionary *registeredInfo = upgrade ? @{@"CFBundleIdentifier":@"dev.test.demo"} : nil;
  RegisterBundle reg = ^BOOL(NSString *bid, NSString *expected, BOOL req, NSDictionary *info) {
    assert([bid isEqual:@"dev.test.demo"]);
    calls++;
    if (mode == 0 || mode == 5) { registeredAt = expected; registeredInfo = info; return YES; }
    if ((mode == 1 || mode == 6) && calls == 1) return NO;
    if ((mode == 2 || mode == 7) && calls <= 2) return NO;
    registeredAt = expected;
    registeredInfo = info;
    return YES;
  };
  if (mode == 3 || mode == 8) {  // crash after moving old aside and placing new
    NSDictionary *j = @{@"old":upgrade ? oldName : @"", @"next":@"Demo.app",
                        @"id":@"dev.test.demo", @"container":@"UUID", @"registered":@(upgrade)};
    assert([j writeToFile:at(entry, @".install.plist") atomically:YES]);
    if (upgrade) assert(moveAside(at(container, oldName), at(entry, @".previous")));
    assert(moveAside(at(entry, @"input/Payload/Demo.app"), at(container, @"Demo.app")));
    assert(restoreInstall(entry, installDictionary(at(entry, @".install.plist")), container, reg));
  } else if (mode == 4 || mode == 9) {  // crash before moving anything
    NSDictionary *j = @{@"old":upgrade ? oldName : @"", @"next":@"Demo.app",
                        @"id":@"dev.test.demo", @"container":@"UUID", @"registered":@(upgrade)};
    assert([j writeToFile:at(entry, @".install.plist") atomically:YES]);
    assert(restoreInstall(entry, installDictionary(at(entry, @".install.plist")), container, reg));
  } else {
    NSString *err = replaceInstall(entry, container, @"dev.test.demo", @"Demo.app", upgrade,
                                   @{@"CFBundleIdentifier":@"dev.test.demo", @"v":@2}, reg, ^(NSString *s, NSString *d){});
    if (mode == 0 || mode == 5) {
      assert(!err && regularMarker(at(entry, @".committed")));
      assert([[NSString stringWithContentsOfFile:at(container, @"Demo.app/mark")
                                        encoding:NSUTF8StringEncoding error:nil] isEqual:@"v2"]);
      if (upgrade && renamed) assert(absent(at(container, oldName)));
      assert([registeredAt isEqual:at(container, @"Demo.app")]);
      assert([registeredInfo[@"v"] isEqual:@2]);
      assert([NSFileManager.defaultManager removeItemAtPath:root error:nil]);
      return;
    }
    assert(err != nil);
    if (mode == 2 || mode == 7) {  // rollback failed once; restart finishes it
      assert(!regularMarker(at(entry, @".rolled-back")));
      assert(restoreInstall(entry, installDictionary(at(entry, @".install.plist")), container, reg));
    } else {
      assert(regularMarker(at(entry, @".rolled-back")));
    }
  }
  if (upgrade) {
    assert([[NSString stringWithContentsOfFile:at(at(container, oldName), @"mark")
                                      encoding:NSUTF8StringEncoding error:nil] isEqual:@"v1"]);
    if (renamed) assert(absent(at(container, @"Demo.app")));
    assert([registeredAt isEqual:at(container, oldName)]);
    assert([registeredInfo[@"CFBundleIdentifier"] isEqual:@"dev.test.demo"] && !registeredInfo[@"v"]);
  } else {
    assert(absent(at(container, @"Demo.app")) && registeredAt == nil && registeredInfo == nil);
  }
  assert(realDirectory(at(entry, @"input/Payload/Demo.app")));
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

  // 5b. Failed .jb-backup creation during a same-name upgrade AND failed rollback restoration
  //     followed by another synchronization must NEVER discard the working v1 bundle!
  writeBundle(at(jbApps, @"Sileo.app"), @"org.coolstar.SileoStore", @"Sileo", @"2", @"sileo-bin-v2-longer");
  NSString *sileoContainer = at(containers, @"org.coolstar.SileoStore");
  NSString *sileoBackup = at(sileoContainer, @".jb-backup");
  if (geteuid() != 0) {
    makeDir(sileoBackup);
    assert([@"pin" writeToFile:at(sileoBackup, @"pinned") atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    chmod(sileoBackup.fileSystemRepresentation, 0500);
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
    chmod(sileoBackup.fileSystemRepresentation, 0755);
    [fm removeItemAtPath:sileoBackup error:nil];
    assert(realDirectory(sileoInstalled));
    assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"Sileo")
                                      encoding:NSUTF8StringEncoding
                                         error:nil] isEqualToString:@"sileo-bin-v1"]);
  }

  // 5b-2. Simulate rollback restoration failure (e.g. a non-directory blocker temporarily occupies
  //       dstApp after v2 is rejected, or .jb-backup cannot move back), leaving the only working
  //       v1 bundle inside .jb-backup/Sileo.app. A second sync while restoration still fails must
  //       preserve .jb-backup/Sileo.app, and a third sync once cleared must recover v1!
  {
    NSString *blockerPath = sileoInstalled;
    syncJailbreakApps(
        jbApps, tracking, pkgClient, lookup,
        ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
          (void)binPath; (void)cache;
          return ADHOC_SIGN_SIGNED;
        },
        ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
          (void)bid; (void)expected;
          if (required && [info[@"CFBundleVersion"] isEqualToString:@"2"]) {
            // Force rollback restoration to fail after swap removal by placing a regular file at
            // sileoInstalled right after removing v2, or by locking .jb-backup/Sileo.app's parent.
            // Specifically: move v2 out and write a regular-file blocker at blockerPath so
            // rollback's `if (swapOk && !absent(dstApp)) removeItemAtPath` removes the file ONLY if
            // we instead place a blocker inside sileoBackup/.. — even simpler: rename sileoBackup/Sileo.app
            // after making a conflicting file during a second step, OR lock sileoBackup when non-root.
            return NO;
          }
          return YES;
        },
        nil);
    // Deterministically create the exact post-failed-rollback state (validating both root & non-root):
    // move live v1 Sileo.app into .jb-backup/Sileo.app and place a regular file at sileoInstalled so
    // recoverPendingJBBackup sees an invalid non-directory at sileoInstalled and refuses to delete .jb-backup!
    makeDir(sileoBackup);
    assert(moveAside(sileoInstalled, at(sileoBackup, @"Sileo.app")));
    assert([@"transient-blocker" writeToFile:blockerPath atomically:YES encoding:NSUTF8StringEncoding error:nil]);

    // Second sync while restoration still cannot place Sileo.app back: .jb-backup/Sileo.app MUST survive!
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
        nil);
    assert(realDirectory(at(sileoBackup, @"Sileo.app")));
    assert([[NSString stringWithContentsOfFile:at(at(sileoBackup, @"Sileo.app"), @"Sileo")
                                      encoding:NSUTF8StringEncoding
                                         error:nil] isEqualToString:@"sileo-bin-v1"]);

    // Clear transient blocker and run sync again (with v2 registration still failing): v1 must be
    // recovered from .jb-backup back to sileoInstalled and re-registered!
    unlink(blockerPath.fileSystemRepresentation);
    __block BOOL recoveredV1 = NO;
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
            recoveredV1 = YES;
            return YES;
          }
          return YES;
        },
        nil);
    assert(recoveredV1);
    assert(absent(sileoBackup));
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

  // 5d. Tracked rootless app replaced by a pending IPA on the first disabled boot:
  //     scan() runs replaceInstall before registerJBApps(enabled=NO). Verify BOTH:
  //     (i) ownership verification in syncJailbreakAppsWithEnabled(..., NO) preserves the newly
  //         installed IPA and retires the stale JB tracking record even before retireTrackedJBApp,
  //     (ii) retireTrackedJBApp explicitly removes the tracking entry on IPA commit.
  {
    NSString *toolBid = @"dev.test.sharedtool";
    writeBundle(at(jbApps, @"Tool.app"), toolBid, @"Tool", @"1", @"jb-tool-v1");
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
    NSString *toolContainer = at(containers, toolBid);
    NSString *toolInstalled = at(toolContainer, @"Tool.app");
    assert(realDirectory(toolInstalled));
    assert(hasJBSyncMarker(toolInstalled, toolBid));
    assert(installDictionary(tracking)[toolBid] != nil);

    // Simulate pending IPA installation taking over toolContainer on the first disabled boot
    // BEFORE syncJailbreakAppsWithEnabled(..., NO, ...) runs (even without retireTrackedJBApp yet).
    NSString *ipaDrop = at(root, @"ipa-drop");
    makeDir(at(ipaDrop, @"Payload"));
    writeBundle(at(ipaDrop, @"Payload/Tool.app"), toolBid, @"Tool", @"2-ipa", @"user-ipa-v2");
    NSString *ipaTx = at(root, @"ipa-tx-1");
    assert(claimInstall(ipaDrop, ipaTx));
    NSDictionary *ipaInfo = installDictionary(at(ipaTx, @"input/Payload/Tool.app/Info.plist"));
    NSString *ipaErr = replaceInstall(
        ipaTx, toolContainer, toolBid, @"Tool.app", YES, ipaInfo,
        ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
          (void)info;
          if (required && expected) [registered addObject:bid];
          else [registered removeObject:bid];
          return YES;
        },
        ^(NSString *s, NSString *d) { (void)s; (void)d; });
    assert(ipaErr == nil);
    assert(!hasJBSyncMarker(toolInstalled, toolBid));

    // Now run disabled JB reconciliation: Sileo.app (still JB-owned) MUST be removed, whereas
    // Tool.app (now owned by the user's IPA!) MUST remain installed & registered!
    syncJailbreakAppsWithEnabled(
        jbApps, tracking, pkgClient, NO, lookup, nil,
        ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
          (void)info;
          if (!required && !expected) [registered removeObject:bid];
          return YES;
        },
        nil);
    assert(absent(sileoInstalled));
    assert(realDirectory(toolInstalled));
    assert([[NSString stringWithContentsOfFile:at(toolInstalled, @"Tool")
                                      encoding:NSUTF8StringEncoding
                                         error:nil] isEqualToString:@"user-ipa-v2"]);
    assert([registered containsObject:toolBid]);
    assert(installDictionary(tracking)[toolBid] == nil);

    // Also verify retireTrackedJBApp directly retires an active tracking record on IPA commit.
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
        nil);
    assert(installDictionary(tracking)[@"org.coolstar.SileoStore"] != nil);
    retireTrackedJBApp(tracking, @"org.coolstar.SileoStore");
    assert(installDictionary(tracking)[@"org.coolstar.SileoStore"] == nil);

    // Re-sync Sileo enabled so step 6 can test ENOENT removal cleanly.
    [fm removeItemAtPath:at(jbApps, @"Tool.app") error:nil];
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
        nil);
    assert(realDirectory(sileoInstalled));
  }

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
    NSString *box = at(root,@"iDroidInbox"), *jobs = at(box,@".transactions"), *drop = at(box,@"a.d");
    makeDir(jobs); makeDir(drop); makeDir(at(box,@".Trash"));
    assert([@"1" writeToFile:at(box,@".wake") atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    assert(claimInstall(drop,at(jobs,@"1")));
    NSArray *left = [NSFileManager.defaultManager contentsOfDirectoryAtPath:box error:nil];
    for (NSString *n in left) assert([n hasPrefix:@"."]);
    assert(realDirectory(at(jobs,@"1/input")) && regularMarker(at(box,@".wake")));
    assert([NSFileManager.defaultManager removeItemAtPath:root error:nil]);
    for (int i=0;i<=9;i++) { exercise(i,NO); exercise(i,YES); }
    assert(!appName(@"../escape.app") && !appName(@"/foo.app") && !appName(@".app"));
    exerciseJBSync();
    puts("20 install cases, JB app sync rollback/ownership/recovery checks, plus isolated inbox state passed");
    puts("done");
  }
  return 0;
}
