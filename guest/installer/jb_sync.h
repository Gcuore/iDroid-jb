// SPDX-License-Identifier: GPL-3.0-or-later
// Synchronizes rootless /private/var/jb/Applications/*.app bundles into containermanagerd
// bundle containers and LaunchServices, with atomic staging, code-signing verification,
// container ownership tracking, and rollback recovery on registration failure.
// Included by idroid-installd.m and tests/guest/installtxn.m.
#ifndef IDROID_JB_SYNC_H
#define IDROID_JB_SYNC_H

#import <Foundation/Foundation.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

#include "adhoc_sign.h"
#import "install_transaction.h"

typedef NSURL* (^JBContainerLookup)(NSString* bundleID, NSError** err);
typedef enum AdhocSignResult (^JBSignBinary)(NSString* binaryPath, NSMutableDictionary<NSString*, id>* infoCache);
typedef BOOL (^JBIsInstalled)(NSString* bundleID, NSString* expectedPath, NSDictionary* info);

static NSString* const kJBSyncMarker = @".idroid-jb-synced";

static inline BOOL writeJBSyncMarker(NSString* appDir, NSString* bundleID) {
  if (!appDir.length || !bundleID.length) return NO;
  NSString* marker = [appDir stringByAppendingPathComponent:kJBSyncMarker];
  NSData* payload = [[bundleID stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
  if (!payload || ![payload writeToFile:marker atomically:YES]) return NO;
  chmod(marker.fileSystemRepresentation, 0644);
  return YES;
}

static inline BOOL hasJBSyncMarker(NSString* appDir, NSString* expectedBundleID) {
  NSString* marker = [appDir stringByAppendingPathComponent:kJBSyncMarker];
  if (!regularMarker(marker)) return NO;
  if (!expectedBundleID.length) return YES;
  NSString* raw = [NSString stringWithContentsOfFile:marker encoding:NSUTF8StringEncoding error:nil];
  NSString* trimmed = [raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
  return !trimmed.length || [trimmed isEqualToString:expectedBundleID];
}

// Retires any rootless tracking record for bundleID once a user-installed IPA takes ownership
// of the MCM bundle container so disabling Sileo or removing a rootless package never deletes
// or unregisters the IPA.
static inline void retireTrackedJBApp(NSString* trackingPlistPath, NSString* bundleID) {
  if (!trackingPlistPath.length || !bundleID.length) return;
  NSDictionary* raw = installDictionary(trackingPlistPath);
  if (![raw isKindOfClass:NSDictionary.class] || !raw[bundleID]) return;
  NSMutableDictionary* updated = [raw mutableCopy];
  [updated removeObjectForKey:bundleID];
  NSData* out = [NSPropertyListSerialization dataWithPropertyList:updated
                                                           format:NSPropertyListBinaryFormat_v1_0
                                                          options:0
                                                            error:nil];
  if (out) [out writeToFile:trackingPlistPath atomically:YES];
}

// Atomically installs the peer-authenticated idroid-pkgclient binary at dstPath, sets mode 0755,
// and signs it via signFn. Returns NO on any read, write, chmod, signing, or rename failure.
static inline BOOL installPkgClientBinaryAt(NSString* dstPath, NSString* clientSrcPath,
                                            JBSignBinary signFn,
                                            NSMutableDictionary<NSString*, id>* infoCache) {
  if (!dstPath.length || !clientSrcPath.length) return NO;
  NSData* client = [NSData dataWithContentsOfFile:clientSrcPath];
  if (!client.length) return NO;
  NSData* existing = [NSData dataWithContentsOfFile:dstPath];
  if (existing && [existing isEqualToData:client]) {
    if (chmod(dstPath.fileSystemRepresentation, 0755) != 0) return NO;
    if (signFn && signFn(dstPath, infoCache) == ADHOC_SIGN_ERROR) return NO;
    return YES;
  }
  NSString* tmp = [dstPath stringByAppendingString:@".new"];
  unlink(tmp.fileSystemRepresentation);
  if (![client writeToFile:tmp atomically:NO]) {
    unlink(tmp.fileSystemRepresentation);
    return NO;
  }
  if (chmod(tmp.fileSystemRepresentation, 0755) != 0) {
    unlink(tmp.fileSystemRepresentation);
    return NO;
  }
  if (signFn && signFn(tmp, infoCache) == ADHOC_SIGN_ERROR) {
    unlink(tmp.fileSystemRepresentation);
    return NO;
  }
  if (rename(tmp.fileSystemRepresentation, dstPath.fileSystemRepresentation) != 0) {
    unlink(tmp.fileSystemRepresentation);
    return NO;
  }
  return YES;
}

static inline void extractTrackedJBEntry(id raw, NSString* jbAppsDir, NSString** outContainer,
                                         NSString** outSource, NSString** outApp, BOOL* outMarked) {
  *outContainer = nil;
  *outSource = nil;
  *outApp = nil;
  if (outMarked) *outMarked = NO;
  if ([raw isKindOfClass:NSDictionary.class]) {
    NSDictionary* d = (NSDictionary*)raw;
    if ([d[@"container"] isKindOfClass:NSString.class]) *outContainer = d[@"container"];
    if ([d[@"source"] isKindOfClass:NSString.class]) *outSource = d[@"source"];
    if ([d[@"app"] isKindOfClass:NSString.class]) *outApp = d[@"app"];
    if (outMarked && [d[@"jb_owned"] respondsToSelector:@selector(boolValue)])
      *outMarked = [d[@"jb_owned"] boolValue];
    if (!(*outSource).length && (*outApp).length && jbAppsDir.length)
      *outSource = [jbAppsDir stringByAppendingPathComponent:*outApp];
  } else if ([raw isKindOfClass:NSString.class]) {
    *outContainer = (NSString*)raw;
  }
}

// Recovers or preserves any unrestored .app bundle left inside <containerPath>/<backupName> by
// a previous interrupted or failed rollback. Returns YES only when <backupName> has been safely
// emptied and removed; returns NO if <backupName> still holds an unrestored bundle (or cannot be
// inspected/removed) so subsequent synchronizations never discard the remaining working bundle.
static inline BOOL recoverPendingJBBackup(NSString* containerPath, NSString* backupName,
                                          NSString* bundleID, RegisterBundle rebuild) {
  NSFileManager* fm = NSFileManager.defaultManager;
  NSString* backupDir = [containerPath stringByAppendingPathComponent:backupName];
  if (absent(backupDir)) return YES;
  if (!realDirectory(backupDir)) return NO;
  NSArray<NSString*>* backupEntries = [fm contentsOfDirectoryAtPath:backupDir error:nil];
  if (!backupEntries) return NO;

  NSMutableArray<NSString*>* backedApps = [NSMutableArray array];
  for (NSString* name in backupEntries) {
    if (appName(name)) [backedApps addObject:name];
  }
  if (!backedApps.count) {
    [fm removeItemAtPath:backupDir error:nil];
    return absent(backupDir);
  }

  NSArray<NSString*>* liveEntries = [fm contentsOfDirectoryAtPath:containerPath error:nil];
  if (!liveEntries) return NO;
  BOOL hasValidLiveApp = NO;
  BOOL hasAnyLiveApp = NO;
  for (NSString* name in liveEntries) {
    if (!appName(name)) continue;
    NSString* liveApp = [containerPath stringByAppendingPathComponent:name];
    if (!realDirectory(liveApp)) continue;
    hasAnyLiveApp = YES;
    if (installDictionary([liveApp stringByAppendingPathComponent:@"Info.plist"]) != nil) {
      hasValidLiveApp = YES;
      break;
    }
  }

  if (!hasAnyLiveApp) {
    NSString* restored = nil;
    for (NSString* old in backedApps) {
      NSString* dst = [containerPath stringByAppendingPathComponent:old];
      if (!moveAside([backupDir stringByAppendingPathComponent:old], dst)) {
        return NO;
      }
      restored = dst;
    }
    if (restored && rebuild) {
      NSDictionary* oldInfo =
          installDictionary([restored stringByAppendingPathComponent:@"Info.plist"]);
      (void)rebuild(bundleID, restored, oldInfo != nil, oldInfo);
    }
  } else if (!hasValidLiveApp) {
    return NO;
  }

  [fm removeItemAtPath:backupDir error:nil];
  return absent(backupDir);
}

static inline BOOL isBundleOwnedByJBRecord(NSString* appPath, NSString* entryName,
                                           NSString* expectedBundleID, NSString* recordedApp,
                                           BOOL recordMarked) {
  NSDictionary* info = installDictionary([appPath stringByAppendingPathComponent:@"Info.plist"]);
  if ([info isKindOfClass:NSDictionary.class]) {
    NSString* bid = info[@"CFBundleIdentifier"];
    if ([bid isKindOfClass:NSString.class] && bid.length && ![bid isEqualToString:expectedBundleID]) {
      return NO;
    }
  }
  if (recordMarked) {
    return hasJBSyncMarker(appPath, expectedBundleID);
  }
  if (hasJBSyncMarker(appPath, expectedBundleID)) return YES;
  if (recordedApp.length && ![entryName isEqualToString:recordedApp]) return NO;
  return YES;
}

static inline void syncJailbreakAppsWithEnabled(NSString* jbAppsDir, NSString* trackingPlistPath,
                                                NSString* pkgClientSrcPath, BOOL enabled,
                                                JBContainerLookup lookupContainer,
                                                JBSignBinary signFn, RegisterBundle rebuild,
                                                JBIsInstalled isInstalled) {
  NSFileManager* fm = NSFileManager.defaultManager;
  NSDictionary* rawPrev = installDictionary(trackingPlistPath);
  NSDictionary* prevTracked = [rawPrev isKindOfClass:NSDictionary.class] ? rawPrev : @{};

  NSArray<NSString*>* items = nil;
  if (!enabled) {
    items = @[];
  } else {
    NSError* scanErr = nil;
    items = [fm contentsOfDirectoryAtPath:jbAppsDir error:&scanErr];
    if (!items) {
      // Only treat jbAppsDir as empty when lstat confirms ENOENT. Any other enumeration error
      // (EACCES, EIO, EMFILE, transient mount state) aborts without removing tracked apps.
      if (!absent(jbAppsDir)) {
        NSLog(@"JB apps: cannot enumerate %@ (%@); preserving tracked apps", jbAppsDir,
              scanErr.localizedDescription);
        return;
      }
      items = @[];
    }
  }
  if (!items.count && !prevTracked.count) return;

  NSMutableDictionary<NSString*, id>* tracked = [NSMutableDictionary dictionary];
  NSMutableSet<NSString*>* seenSourcePaths = [NSMutableSet set];

  for (NSString* item in [items sortedArrayUsingSelector:@selector(compare:)]) {
    if (!appName(item)) continue;
    @autoreleasepool {
      NSString* srcApp = [jbAppsDir stringByAppendingPathComponent:item];
      if (!realDirectory(srcApp)) continue;
      [seenSourcePaths addObject:srcApp];

      NSDictionary* info = installDictionary([srcApp stringByAppendingPathComponent:@"Info.plist"]);
      if (![info isKindOfClass:NSDictionary.class]) continue;
      NSString* bundleID = info[@"CFBundleIdentifier"];
      NSString* exe = info[@"CFBundleExecutable"];
      if (![bundleID isKindOfClass:NSString.class] || !bundleID.length ||
          ![exe isKindOfClass:NSString.class] || !exe.length ||
          ![exe isEqualToString:exe.lastPathComponent]) {
        continue;
      }

      void (^preservePrevious)(void) = ^(void) {
        if (prevTracked[bundleID]) tracked[bundleID] = prevTracked[bundleID];
      };

      struct stat srcSt;
      if (stat([srcApp stringByAppendingPathComponent:exe].fileSystemRepresentation, &srcSt) != 0 ||
          !S_ISREG(srcSt.st_mode)) {
        preservePrevious();
        continue;
      }

      const BOOL isSileo = [bundleID isEqualToString:@"org.coolstar.SileoStore"];
      NSMutableDictionary<NSString*, id>* srcCache = [NSMutableDictionary dictionary];
      srcCache[srcApp] = info;
      if (isSileo) {
        (void)installPkgClientBinaryAt([srcApp stringByAppendingPathComponent:@"giveMeRoot"],
                                       pkgClientSrcPath, signFn, srcCache);
      }

      NSError* err = nil;
      NSURL* bundle = lookupContainer ? lookupContainer(bundleID, &err) : nil;
      if (!bundle || !bundle.path.length || !realDirectory(bundle.path)) {
        NSLog(@"JB app %@: container lookup failed: %@", bundleID, err.localizedDescription);
        preservePrevious();
        continue;
      }

      // Recover or preserve any unrestored bundle from an earlier failed rollback before
      // touching .jb-backup or staging a replacement.
      if (!recoverPendingJBBackup(bundle.path, @".jb-backup", bundleID, rebuild) ||
          !recoverPendingJBBackup(bundle.path, @".jb-remove-backup", bundleID, rebuild)) {
        NSLog(@"JB app %@: pending backup in %@ could not be recovered yet; preserving backup",
              bundleID, bundle.path);
        preservePrevious();
        continue;
      }

      NSDictionary* record = @{
        @"container" : bundle.path,
        @"source" : srcApp,
        @"app" : item,
        @"jb_owned" : @YES,
      };

      NSString* dstApp = [bundle.path stringByAppendingPathComponent:item];
      struct stat dstSt;
      BOOL upToDate =
          realDirectory(dstApp) &&
          stat([dstApp stringByAppendingPathComponent:exe].fileSystemRepresentation, &dstSt) == 0 &&
          dstSt.st_size == srcSt.st_size && dstSt.st_mtime >= srcSt.st_mtime;
      if (upToDate) {
        BOOL prevMarked = NO;
        if (prevTracked[bundleID]) {
          NSString *pc = nil, *ps = nil, *pa = nil;
          extractTrackedJBEntry(prevTracked[bundleID], jbAppsDir, &pc, &ps, &pa, &prevMarked);
        }
        // If this bundle was previously tracked with jb_owned=YES and no longer carries our
        // ownership marker, a user IPA replaced it in the shared container: retire JB tracking.
        if (prevMarked && !hasJBSyncMarker(dstApp, bundleID)) {
          continue;
        }
        NSMutableDictionary<NSString*, id>* dstCache = [NSMutableDictionary dictionary];
        dstCache[dstApp] = info;
        BOOL clientOk = !isSileo ||
                        installPkgClientBinaryAt([dstApp stringByAppendingPathComponent:@"giveMeRoot"],
                                                 pkgClientSrcPath, signFn, dstCache);
        if (clientOk && writeJBSyncMarker(dstApp, bundleID)) {
          if (isInstalled && isInstalled(bundleID, dstApp, info)) {
            tracked[bundleID] = record;
            continue;
          }
          if (rebuild && rebuild(bundleID, dstApp, YES, info)) {
            tracked[bundleID] = record;
            continue;
          }
        }
      }

      // Stage inside <container>/.jb-staging/<Name>.app so stagingApp keeps the ".app" extension
      // required by signBinary to attach main-app entitlements (team + keychain access group).
      NSString* stagingDir = [bundle.path stringByAppendingPathComponent:@".jb-staging"];
      NSString* stagingApp = [stagingDir stringByAppendingPathComponent:item];
      NSString* backupDir = [bundle.path stringByAppendingPathComponent:@".jb-backup"];
      [fm removeItemAtPath:stagingDir error:nil];

      if (![fm createDirectoryAtPath:stagingDir withIntermediateDirectories:YES attributes:nil error:&err] ||
          ![fm copyItemAtPath:srcApp toPath:stagingApp error:&err]) {
        NSLog(@"JB app %@: staging copy failed: %@", bundleID, err.localizedDescription);
        [fm removeItemAtPath:stagingDir error:nil];
        preservePrevious();
        continue;
      }

      chmod(stagingApp.fileSystemRepresentation, 0755);
      NSMutableDictionary<NSString*, id>* infoCache = [NSMutableDictionary dictionary];
      infoCache[stagingApp] = info;
      unsigned signedCount = 0;
      BOOL signFailed = NO;
      for (NSString* rel in [[fm enumeratorAtPath:stagingApp] allObjects]) {
        @autoreleasepool {
          NSString* full = [stagingApp stringByAppendingPathComponent:rel];
          struct stat fst;
          if (lstat(full.fileSystemRepresentation, &fst) == 0 && !S_ISLNK(fst.st_mode)) {
            chmod(full.fileSystemRepresentation, 0755);
          }
          if (signFn) {
            enum AdhocSignResult sr = signFn(full, infoCache);
            if (sr == ADHOC_SIGN_SIGNED) {
              ++signedCount;
            } else if (sr == ADHOC_SIGN_ERROR) {
              NSLog(@"JB app %@: failed to ad-hoc sign %@", bundleID, rel);
              signFailed = YES;
              break;
            }
          }
        }
      }
      if (!signFailed && isSileo) {
        if (!installPkgClientBinaryAt([stagingApp stringByAppendingPathComponent:@"giveMeRoot"],
                                      pkgClientSrcPath, signFn, infoCache)) {
          NSLog(@"JB app %@: failed to stage giveMeRoot helper", bundleID);
          signFailed = YES;
        }
      }
      if (!signFailed && !writeJBSyncMarker(stagingApp, bundleID)) {
        signFailed = YES;
      }
      if (signFailed) {
        [fm removeItemAtPath:stagingDir error:nil];
        preservePrevious();
        continue;
      }

      // Preserve existing .app bundle(s) in backupDir until rebuild confirms registration.
      NSArray<NSString*>* containerEntries = [fm contentsOfDirectoryAtPath:bundle.path error:nil];
      if (!containerEntries) {
        [fm removeItemAtPath:stagingDir error:nil];
        preservePrevious();
        continue;
      }
      NSMutableArray<NSString*>* backedUp = [NSMutableArray array];
      BOOL backupOk = YES;
      for (NSString* old in containerEntries) {
        if (!appName(old)) continue;
        if (!backedUp.count &&
            ![fm createDirectoryAtPath:backupDir withIntermediateDirectories:YES attributes:nil error:&err]) {
          backupOk = NO;
          break;
        }
        if (!moveAside([bundle.path stringByAppendingPathComponent:old],
                       [backupDir stringByAppendingPathComponent:old])) {
          backupOk = NO;
          break;
        }
        [backedUp addObject:old];
      }

      BOOL swapOk = backupOk && moveAside(stagingApp, dstApp);
      [fm removeItemAtPath:stagingDir error:nil];
      BOOL registered = swapOk && (!rebuild || rebuild(bundleID, dstApp, YES, info));
      if (!registered) {
        NSLog(@"JB app %@: swap/registration failed (swap=%d); rolling back", bundleID, swapOk);
        // Only remove dstApp when swapOk published stagingApp there; if backup creation or
        // moving the previous bundle aside failed (!backupOk), dstApp still holds the working app.
        if (swapOk && !absent(dstApp)) [fm removeItemAtPath:dstApp error:nil];
        NSString* restoredOld = nil;
        BOOL allRestored = YES;
        for (NSString* old in backedUp) {
          NSString* target = [bundle.path stringByAppendingPathComponent:old];
          if (moveAside([backupDir stringByAppendingPathComponent:old], target)) {
            restoredOld = target;
          } else {
            allRestored = NO;
          }
        }
        if (allRestored) [fm removeItemAtPath:backupDir error:nil];
        if (restoredOld && rebuild) {
          NSDictionary* oldInfo =
              installDictionary([restoredOld stringByAppendingPathComponent:@"Info.plist"]);
          (void)rebuild(bundleID, restoredOld, oldInfo != nil, oldInfo);
        }
        preservePrevious();
        continue;
      }

      [fm removeItemAtPath:backupDir error:nil];
      tracked[bundleID] = record;
      if (signedCount > 0) NSLog(@"JB app %@: ad-hoc signed %u Mach-O file(s)", bundleID, signedCount);
      NSLog(@"JB app %@ registered from %@", bundleID, srcApp);
    }
  }

  // Reconcile removals: only remove a previously tracked bundle when lstat on its recorded
  // /private/var/jb/Applications/<App>.app confirms ENOENT (or Sileo is disabled for this boot),
  // verify container ownership so a replacement IPA is never removed, and keep a backup until
  // LaunchServices rebuild confirms unregistration.
  for (NSString* oldID in prevTracked) {
    if (tracked[oldID]) continue;
    NSString *oldContainer = nil, *oldSource = nil, *oldApp = nil;
    BOOL recordMarked = NO;
    extractTrackedJBEntry(prevTracked[oldID], jbAppsDir, &oldContainer, &oldSource, &oldApp,
                          &recordMarked);
    if (!oldContainer.length) continue;

    if (enabled && oldSource.length) {
      if ([seenSourcePaths containsObject:oldSource] || !absent(oldSource)) {
        tracked[oldID] = prevTracked[oldID];
        continue;
      }
    } else if (enabled && !absent(jbAppsDir)) {
      // Legacy string record without a recorded source path: verify inside oldContainer which
      // .app leaf was installed and check <jbAppsDir>/<leaf> via lstat before removing.
      NSArray<NSString*>* existing = [fm contentsOfDirectoryAtPath:oldContainer error:nil];
      if (!existing) {
        tracked[oldID] = prevTracked[oldID];
        continue;
      }
      BOOL sourceStillPresent = NO;
      for (NSString* entry in existing) {
        if (appName(entry) && !absent([jbAppsDir stringByAppendingPathComponent:entry])) {
          sourceStillPresent = YES;
          break;
        }
      }
      if (sourceStillPresent) {
        tracked[oldID] = prevTracked[oldID];
        continue;
      }
    }

    if (!realDirectory(oldContainer)) continue;
    if (!recoverPendingJBBackup(oldContainer, @".jb-backup", oldID, rebuild) ||
        !recoverPendingJBBackup(oldContainer, @".jb-remove-backup", oldID, rebuild)) {
      tracked[oldID] = prevTracked[oldID];
      continue;
    }

    NSArray<NSString*>* entries = [fm contentsOfDirectoryAtPath:oldContainer error:nil];
    if (!entries) {
      tracked[oldID] = prevTracked[oldID];
      continue;
    }

    NSMutableArray<NSString*>* jbEntries = [NSMutableArray array];
    BOOL hasForeignApp = NO;
    for (NSString* entry in entries) {
      if (!appName(entry)) continue;
      NSString* entryPath = [oldContainer stringByAppendingPathComponent:entry];
      if (!realDirectory(entryPath)) continue;
      if (isBundleOwnedByJBRecord(entryPath, entry, oldID, oldApp, recordMarked)) {
        [jbEntries addObject:entry];
      } else {
        hasForeignApp = YES;
      }
    }
    // An IPA has taken ownership of oldContainer: retire the stale JB tracking record without
    // moving or unregistering the user's IPA bundle.
    if (hasForeignApp && !jbEntries.count) {
      NSLog(@"JB app %@: container %@ is now owned by an installed IPA; retiring JB tracking",
            oldID, oldContainer);
      continue;
    }

    NSString* rmBackup = [oldContainer stringByAppendingPathComponent:@".jb-remove-backup"];
    NSMutableArray<NSString*>* movedOut = [NSMutableArray array];
    BOOL moveOk = YES;
    for (NSString* entry in jbEntries) {
      if (!movedOut.count &&
          ![fm createDirectoryAtPath:rmBackup withIntermediateDirectories:YES attributes:nil error:nil]) {
        moveOk = NO;
        break;
      }
      if (!moveAside([oldContainer stringByAppendingPathComponent:entry],
                     [rmBackup stringByAppendingPathComponent:entry])) {
        moveOk = NO;
        break;
      }
      [movedOut addObject:entry];
    }
    if (!movedOut.count && moveOk) continue;  // already gone

    BOOL unregOk = moveOk && !hasForeignApp && (!rebuild || rebuild(oldID, nil, NO, nil));
    if (!unregOk && !(moveOk && hasForeignApp)) {
      NSString* restored = nil;
      BOOL allRestored = YES;
      for (NSString* entry in movedOut) {
        NSString* dst = [oldContainer stringByAppendingPathComponent:entry];
        if (moveAside([rmBackup stringByAppendingPathComponent:entry], dst)) {
          restored = dst;
        } else {
          allRestored = NO;
        }
      }
      if (allRestored) [fm removeItemAtPath:rmBackup error:nil];
      if (restored && rebuild) {
        NSDictionary* oldInfo =
            installDictionary([restored stringByAppendingPathComponent:@"Info.plist"]);
        (void)rebuild(oldID, restored, oldInfo != nil, oldInfo);
      }
      tracked[oldID] = prevTracked[oldID];
      continue;
    }
    [fm removeItemAtPath:rmBackup error:nil];
    NSLog(@"JB app %@ unregistered and removed from %@", oldID, oldContainer);
  }

  if (![tracked isEqualToDictionary:prevTracked]) {
    NSString* parent = trackingPlistPath.stringByDeletingLastPathComponent;
    if (parent.length) [fm createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:nil error:nil];
    NSData* out = [NSPropertyListSerialization dataWithPropertyList:tracked
                                                             format:NSPropertyListBinaryFormat_v1_0
                                                            options:0
                                                              error:nil];
    if (out) [out writeToFile:trackingPlistPath atomically:YES];
  }
}

static inline void syncJailbreakApps(NSString* jbAppsDir, NSString* trackingPlistPath,
                                     NSString* pkgClientSrcPath, JBContainerLookup lookupContainer,
                                     JBSignBinary signFn, RegisterBundle rebuild,
                                     JBIsInstalled isInstalled) {
  syncJailbreakAppsWithEnabled(jbAppsDir, trackingPlistPath, pkgClientSrcPath, YES, lookupContainer,
                               signFn, rebuild, isInstalled);
}

#endif  // IDROID_JB_SYNC_H
