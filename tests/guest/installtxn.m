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
  __block NSMutableDictionary<NSString *, NSString *> *registeredVer = [NSMutableDictionary dictionary];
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
        if (required && expected) registeredVer[bid] = info[@"CFBundleVersion"] ?: @"";
        else [registeredVer removeObjectForKey:bid];
        return YES;
      },
      ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
        (void)expected;
        NSString *v = registeredVer[bid];
        return v != nil && (!info[@"CFBundleVersion"] || [v isEqualToString:info[@"CFBundleVersion"]]);
      });
  assert(sawAppExtensionOnStage);
  NSString *sileoInstalled = at(at(containers, @"org.coolstar.SileoStore"), @"Sileo.app");
  assert(realDirectory(sileoInstalled));
  assert(hasJBSyncMarker(sileoInstalled, @"org.coolstar.SileoStore"));
  assert(hasJBCommitMarker(sileoInstalled));
  assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"giveMeRoot")
                                    encoding:NSUTF8StringEncoding
                                       error:nil] isEqualToString:@"pkgclient-v1"]);

  // 2. ADHOC_SIGN_ERROR during an upgrade aborts staging and preserves the working v1 bundle.
  writeBundle(at(jbApps, @"Sileo.app"), @"org.coolstar.SileoStore", @"Sileo", @"2", @"sileo-bin-v2-longer");
  syncJailbreakApps(
      jbApps, tracking, pkgClient, lookup,
      ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
        (void)binPath; (void)cache;
        return ADHOC_SIGN_ERROR;
      },
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)bid; (void)expected; (void)required; (void)info;
        return YES;
      },
      nil);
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
      nil);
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
        if (required && [info[@"CFBundleVersion"] isEqualToString:@"2"]) return NO;
        if (required && [expected isEqualToString:sileoInstalled] &&
            [info[@"CFBundleVersion"] isEqualToString:@"1"]) {
          restoredV1 = YES;
          registeredVer[bid] = @"1";
          return YES;
        }
        return NO;
      },
      nil);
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
      nil);
  assert(realDirectory(sileoInstalled));
  if (geteuid() != 0) {
    chmod(jbApps.fileSystemRepresentation, 0000);
    syncJailbreakApps(jbApps, tracking, pkgClient, lookup, nil, nil, nil);
    chmod(jbApps.fileSystemRepresentation, 0755);
    assert(realDirectory(sileoInstalled));
  }

  // 5b. Failed .jb-backup creation during a same-name upgrade, obstructed rollback restoration,
  //     AND an interrupted swap between moveAside(stagingApp, dstApp) and LaunchServices
  //     registration followed by a failed registration retry must ALL preserve working v1!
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
        nil);
    chmod(sileoBackup.fileSystemRepresentation, 0755);
    [fm removeItemAtPath:sileoBackup error:nil];
    assert(realDirectory(sileoInstalled));
    assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"Sileo")
                                      encoding:NSUTF8StringEncoding
                                         error:nil] isEqualToString:@"sileo-bin-v1"]);
  }

  // 5b-2. Obstructed destination after failed rollback retains .jb-backup across a second sync,
  //       and recovers v1 once cleared.
  {
    makeDir(sileoBackup);
    assert(moveAside(sileoInstalled, at(sileoBackup, @"Sileo.app")));
    assert([@"transient-blocker" writeToFile:sileoInstalled atomically:YES encoding:NSUTF8StringEncoding error:nil]);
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
    unlink(sileoInstalled.fileSystemRepresentation);
    __block BOOL recoveredV1 = NO;
    syncJailbreakApps(
        jbApps, tracking, pkgClient, lookup,
        ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
          (void)binPath; (void)cache;
          return ADHOC_SIGN_SIGNED;
        },
        ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
          if (required && [info[@"CFBundleVersion"] isEqualToString:@"2"]) return NO;
          if (required && [expected isEqualToString:sileoInstalled] &&
              [info[@"CFBundleVersion"] isEqualToString:@"1"]) {
            recoveredV1 = YES;
            registeredVer[bid] = @"1";
            return YES;
          }
          return YES;
        },
        nil);
    assert(recoveredV1 && absent(sileoBackup) && realDirectory(sileoInstalled));
    assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"Sileo")
                                      encoding:NSUTF8StringEncoding
                                         error:nil] isEqualToString:@"sileo-bin-v1"]);
  }

  // 5b-3. Interruption right after swapOk published v2 to dstApp (valid Info.plist + sync marker,
  //       but NO kJBCommitMarker yet) while working v1 sits in .jb-backup/Sileo.app, followed by
  //       a scan where v2 registration fails: recovery MUST NOT discard .jb-backup before
  //       confirming registration, and MUST restore & re-register working v1!
  {
    @try {
      syncJailbreakApps(
          jbApps, tracking, pkgClient, lookup,
          ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
            (void)binPath; (void)cache;
            return ADHOC_SIGN_SIGNED;
          },
          ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
            (void)bid; (void)expected;
            if (required && [info[@"CFBundleVersion"] isEqualToString:@"2"]) {
              @throw @"crash-between-swap-and-registration";
            }
            return YES;
          },
          nil);
      assert(!"expected simulated crash");
    } @catch (NSString *simCrash) {
      assert([simCrash isEqualToString:@"crash-between-swap-and-registration"]);
    }
    // Verify exact interrupted-swap state: v2 is live at sileoInstalled with Info.plist, lacks
    // kJBCommitMarker, and working v1 sits in .jb-backup/Sileo.app!
    assert(realDirectory(sileoInstalled) && !hasJBCommitMarker(sileoInstalled));
    assert(realDirectory(at(sileoBackup, @"Sileo.app")));
    assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"Sileo")
                                      encoding:NSUTF8StringEncoding
                                         error:nil] isEqualToString:@"sileo-bin-v2-longer"]);

    // Next scan runs and v2 registration fails: v1 MUST be restored from .jb-backup and registered!
    __block BOOL restoredAfterInterruptedSwap = NO;
    syncJailbreakApps(
        jbApps, tracking, pkgClient, lookup,
        ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
          (void)binPath; (void)cache;
          return ADHOC_SIGN_SIGNED;
        },
        ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
          if (required && [info[@"CFBundleVersion"] isEqualToString:@"2"]) return NO;
          if (required && [expected isEqualToString:sileoInstalled] &&
              [info[@"CFBundleVersion"] isEqualToString:@"1"]) {
            restoredAfterInterruptedSwap = YES;
            registeredVer[bid] = @"1";
            return YES;
          }
          return NO;
        },
        ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
          (void)expected;
          NSString *v = registeredVer[bid];
          return v != nil && (!info[@"CFBundleVersion"] || [v isEqualToString:info[@"CFBundleVersion"]]);
        });
    assert(restoredAfterInterruptedSwap);
    assert(absent(sileoBackup));
    assert(realDirectory(sileoInstalled) && hasJBCommitMarker(sileoInstalled));
    assert([[NSString stringWithContentsOfFile:at(sileoInstalled, @"Sileo")
                                      encoding:NSUTF8StringEncoding
                                         error:nil] isEqualToString:@"sileo-bin-v1"]);
    assert([registeredVer[@"org.coolstar.SileoStore"] isEqualToString:@"1"]);
  }

  // 5c. Disabling Sileo (enabled = NO) unregisters the Home Screen bundle copy while keeping
  //     /var/jb/Applications/Sileo.app intact, and re-enabling (enabled = YES) re-registers it.
  writeBundle(at(jbApps, @"Sileo.app"), @"org.coolstar.SileoStore", @"Sileo", @"1", @"sileo-bin-v1");
  syncJailbreakAppsWithEnabled(
      jbApps, tracking, pkgClient, NO, lookup, nil,
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)info;
        if (!required && !expected) [registeredVer removeObjectForKey:bid];
        return YES;
      },
      nil);
  assert(absent(sileoInstalled));
  assert(realDirectory(at(jbApps, @"Sileo.app")));
  assert(!registeredVer[@"org.coolstar.SileoStore"]);
  syncJailbreakAppsWithEnabled(
      jbApps, tracking, pkgClient, YES, lookup,
      ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
        (void)binPath; (void)cache;
        return ADHOC_SIGN_SIGNED;
      },
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        if (required && expected) registeredVer[bid] = info[@"CFBundleVersion"] ?: @"";
        return YES;
      },
      ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
        (void)expected; (void)info;
        return registeredVer[bid] != nil;
      });
  assert(realDirectory(sileoInstalled));
  assert([registeredVer[@"org.coolstar.SileoStore"] isEqualToString:@"1"]);

  // 5d. Tracked rootless app replaced by a user IPA: must survive BOTH disabled reconciliation
  //     AND re-enabling Sileo (both up-to-date same-size and different-size staging paths) while
  //     the original rootless source in /var/jb/Applications/Tool.app still exists!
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
          if (required && expected) registeredVer[bid] = info[@"CFBundleVersion"] ?: @"";
          return YES;
        },
        nil);
    NSString *toolContainer = at(containers, toolBid);
    NSString *toolInstalled = at(toolContainer, @"Tool.app");
    assert(realDirectory(toolInstalled) && hasJBSyncMarker(toolInstalled, toolBid));

    // Pending IPA installation takes over toolContainer on the first disabled boot.
    NSString *ipaDrop = at(root, @"ipa-drop");
    makeDir(at(ipaDrop, @"Payload"));
    writeBundle(at(ipaDrop, @"Payload/Tool.app"), toolBid, @"Tool", @"2-ipa", @"user-ipa-v2-payload");
    NSString *ipaTx = at(root, @"ipa-tx-1");
    assert(claimInstall(ipaDrop, ipaTx));
    NSDictionary *ipaInfo = installDictionary(at(ipaTx, @"input/Payload/Tool.app/Info.plist"));
    NSString *ipaErr = replaceInstall(
        ipaTx, toolContainer, toolBid, @"Tool.app", YES, ipaInfo,
        ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
          if (required && expected) registeredVer[bid] = info[@"CFBundleVersion"] ?: @"";
          else [registeredVer removeObjectForKey:bid];
          return YES;
        },
        ^(NSString *s, NSString *d) { (void)s; (void)d; });
    assert(ipaErr == nil && !hasJBSyncMarker(toolInstalled, toolBid));

    // Disabled boot reconciliation removes Sileo.app but preserves the user's Tool.app IPA!
    syncJailbreakAppsWithEnabled(
        jbApps, tracking, pkgClient, NO, lookup, nil,
        ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
          (void)info;
          if (!required && !expected) [registeredVer removeObjectForKey:bid];
          return YES;
        },
        nil);
    assert(absent(sileoInstalled));
    assert(realDirectory(toolInstalled));
    assert([[NSString stringWithContentsOfFile:at(toolInstalled, @"Tool")
                                      encoding:NSUTF8StringEncoding
                                         error:nil] isEqualToString:@"user-ipa-v2-payload"]);
    assert([registeredVer[toolBid] isEqualToString:@"2-ipa"]);
    assert(installDictionary(tracking)[toolBid] == nil);

    // Re-enable Sileo while /var/jb/Applications/Tool.app STILL exists (testing both different-size
    // staging path AND same-size upToDate path): Tool.app IPA MUST NOT be reclaimed or overwritten!
    for (int sameSize = 0; sameSize <= 1; ++sameSize) {
      if (sameSize) {
        writeBundle(at(jbApps, @"Tool.app"), toolBid, @"Tool", @"1", @"19-byte-jb-payload!");
      }
      syncJailbreakAppsWithEnabled(
          jbApps, tracking, pkgClient, YES, lookup,
          ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
            (void)binPath; (void)cache;
            return ADHOC_SIGN_SIGNED;
          },
          ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
            if (required && expected) registeredVer[bid] = info[@"CFBundleVersion"] ?: @"";
            else [registeredVer removeObjectForKey:bid];
            return YES;
          },
          ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
            (void)expected;
            NSString *v = registeredVer[bid];
            return v != nil && (!info[@"CFBundleVersion"] || [v isEqualToString:info[@"CFBundleVersion"]]);
          });
      assert(realDirectory(sileoInstalled));
      assert(realDirectory(toolInstalled));
      assert(!hasJBSyncMarker(toolInstalled, toolBid));
      assert([[NSString stringWithContentsOfFile:at(toolInstalled, @"Tool")
                                        encoding:NSUTF8StringEncoding
                                           error:nil] isEqualToString:@"user-ipa-v2-payload"]);
      assert([registeredVer[toolBid] isEqualToString:@"2-ipa"]);
      assert(installDictionary(tracking)[toolBid] == nil);
    }

    // 5d-2. Interrupted rootless upgrade leaving .jb-backup present, followed by a successful
    //       same-ID IPA installation (stripping JB markers and retiring tracking) BEFORE the
    //       next synchronization: backup recovery MUST preserve the marker-free IPA and retire
    //       the obsolete .jb-backup once IPA registration is confirmed!
    {
      NSString *toolBackup = at(toolContainer, @".jb-backup");
      makeDir(toolBackup);
      writeBundle(at(toolBackup, @"Tool.app"), toolBid, @"Tool", @"1", @"stale-jb-backup-v1");
      (void)writeJBSyncMarker(at(toolBackup, @"Tool.app"), toolBid);
      (void)writeJBCommitMarker(at(toolBackup, @"Tool.app"));
      retireTrackedJBApp(tracking, toolBid);
      syncJailbreakAppsWithEnabled(
          jbApps, tracking, pkgClient, YES, lookup,
          ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
            (void)binPath; (void)cache;
            return ADHOC_SIGN_SIGNED;
          },
          ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
            if (required && expected) registeredVer[bid] = info[@"CFBundleVersion"] ?: @"";
            else [registeredVer removeObjectForKey:bid];
            return YES;
          },
          ^BOOL(NSString *bid, NSString *expected, NSDictionary *info) {
            (void)expected;
            NSString *v = registeredVer[bid];
            return v != nil && (!info[@"CFBundleVersion"] || [v isEqualToString:info[@"CFBundleVersion"]]);
          });
      assert(absent(toolBackup));
      assert(realDirectory(toolInstalled) && !hasJBSyncMarker(toolInstalled, toolBid));
      assert([[NSString stringWithContentsOfFile:at(toolInstalled, @"Tool")
                                        encoding:NSUTF8StringEncoding
                                           error:nil] isEqualToString:@"user-ipa-v2-payload"]);
      assert([registeredVer[toolBid] isEqualToString:@"2-ipa"]);
    }

    // Also verify retireTrackedJBApp directly retires an active tracking record on IPA commit.
    assert(installDictionary(tracking)[@"org.coolstar.SileoStore"] != nil);
    retireTrackedJBApp(tracking, @"org.coolstar.SileoStore");
    assert(installDictionary(tracking)[@"org.coolstar.SileoStore"] == nil);
    // Re-sync Sileo once so step 6 tests ENOENT removal cleanly.
    [fm removeItemAtPath:at(jbApps, @"Tool.app") error:nil];
    syncJailbreakApps(
        jbApps, tracking, pkgClient, lookup,
        ^enum AdhocSignResult(NSString *binPath, NSMutableDictionary<NSString *, id> *cache) {
          (void)binPath; (void)cache;
          return ADHOC_SIGN_SIGNED;
        },
        ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
          if (required && expected) registeredVer[bid] = info[@"CFBundleVersion"] ?: @"";
          return YES;
        },
        nil);
    assert(realDirectory(sileoInstalled) && installDictionary(tracking)[@"org.coolstar.SileoStore"] != nil);
  }

  // 6. Genuine ENOENT removal unregisters and deletes the container bundle copy.
  assert([fm removeItemAtPath:at(jbApps, @"Sileo.app") error:nil]);
  syncJailbreakApps(
      jbApps, tracking, pkgClient, lookup, nil,
      ^BOOL(NSString *bid, NSString *expected, BOOL required, NSDictionary *info) {
        (void)info;
        assert([bid isEqualToString:@"org.coolstar.SileoStore"] && !expected && !required);
        [registeredVer removeObjectForKey:bid];
        return YES;
      },
      nil);
  assert(absent(sileoInstalled));
  assert(!registeredVer[@"org.coolstar.SileoStore"]);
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
    puts("20 install cases plus isolated inbox state passed");
    puts("done");
  }
  return 0;
}
