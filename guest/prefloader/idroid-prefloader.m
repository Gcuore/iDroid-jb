// SPDX-License-Identifier: GPL-3.0-or-later

// Clean-room PreferenceLoader bridge for iOS 27+ Preferences.app.
//
// In iOS 27.2.1, Settings ("General") migrated from PSGGeneralController to SwiftUI
// (GeneralSettingsListItemProvider), so legacy PreferenceLoader 2.2.8's hook on
// -[PSGGeneralController specifiers] is never invoked. When tweaks are enabled and
// /var/jb/Library/PreferenceLoader/Preferences contains at least one plist entry,
// this dylib adds a compact, draggable "Tweaks" button inside Preferences.app that
// presents a native PSListController populated via libprefs.dylib so every installed
// tweak preference bundle (e.g. Choicy, Cylinder Reborn) opens natively.

#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>

static NSString *const kPrefsDir = @"/var/jb/Library/PreferenceLoader/Preferences";
static const NSInteger kButtonTag = 0x54574B53;  // 'TWKS'

static BOOL hasPreferenceLoaderEntries(void) {
  NSFileManager *fm = [NSFileManager defaultManager];
  BOOL isDir = NO;
  if (![fm fileExistsAtPath:kPrefsDir isDirectory:&isDir] || !isDir) return NO;
  NSArray<NSString *> *sub = [fm subpathsOfDirectoryAtPath:kPrefsDir error:nil];
  for (NSString *rel in sub) {
    if ([[rel pathExtension] isEqualToString:@"plist"]) return YES;
  }
  return NO;
}

static void ensurePreferencesFrameworksLoaded(void) {
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    dlopen("/System/Library/PrivateFrameworks/Preferences.framework/Preferences",
           RTLD_NOW | RTLD_GLOBAL);
    dlopen("/var/jb/usr/lib/libprefs.dylib", RTLD_NOW | RTLD_GLOBAL);
  });
}

static id idroid_tweaks_specifiers(id self, SEL _cmd) {
  (void)_cmd;
  Ivar iv = class_getInstanceVariable([self class], "_specifiers");
  if (iv) {
    id existing = object_getIvar(self, iv);
    if (existing) return existing;
  }

  ensurePreferencesFrameworksLoaded();
  Class psSpecCls = NSClassFromString(@"PSSpecifier");
  SEL filterSel = NSSelectorFromString(@"environmentPassesPreferenceLoaderFilter:");
  SEL fromEntrySel = NSSelectorFromString(
      @"specifiersFromEntry:sourcePreferenceLoaderBundlePath:title:");
  SEL groupSel = NSSelectorFromString(@"groupSpecifierWithName:");
  SEL nameSel = NSSelectorFromString(@"name");

  NSMutableArray *loaded = [NSMutableArray array];
  NSFileManager *fm = [NSFileManager defaultManager];
  NSArray<NSString *> *subpaths = [fm subpathsOfDirectoryAtPath:kPrefsDir error:nil];

  for (NSString *rel in subpaths) {
    if (![[rel pathExtension] isEqualToString:@"plist"]) continue;
    NSString *fullPath = [kPrefsDir stringByAppendingPathComponent:rel];
    NSDictionary *pl = [NSDictionary dictionaryWithContentsOfFile:fullPath];
    if (![pl isKindOfClass:[NSDictionary class]]) continue;

    id filter = pl[@"filter"];
    if (filter && psSpecCls && [psSpecCls respondsToSelector:filterSel]) {
      BOOL pass = ((BOOL (*)(id, SEL, id))objc_msgSend)(psSpecCls, filterSel, filter);
      if (!pass) continue;
    }

    NSDictionary *entry = pl[@"entry"];
    if (![entry isKindOfClass:[NSDictionary class]]) continue;
    id entryFilter = entry[@"filter"];
    if (entryFilter && psSpecCls && [psSpecCls respondsToSelector:filterSel]) {
      BOOL pass = ((BOOL (*)(id, SEL, id))objc_msgSend)(psSpecCls, filterSel, entryFilter);
      if (!pass) continue;
    }

    NSString *title = [[rel lastPathComponent] stringByDeletingPathExtension];
    NSString *sourceBundlePath = [fullPath stringByDeletingLastPathComponent];
    if ([self respondsToSelector:fromEntrySel]) {
      id specs = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
          self, fromEntrySel, entry, sourceBundlePath, title);
      if ([specs isKindOfClass:[NSArray class]]) {
        [loaded addObjectsFromArray:(NSArray *)specs];
      }
    }
  }

  [loaded sortUsingComparator:^NSComparisonResult(id a, id b) {
    NSString *na = [a respondsToSelector:nameSel]
                       ? ((id (*)(id, SEL))objc_msgSend)(a, nameSel)
                       : @"";
    NSString *nb = [b respondsToSelector:nameSel]
                       ? ((id (*)(id, SEL))objc_msgSend)(b, nameSel)
                       : @"";
    if (![na isKindOfClass:[NSString class]]) na = @"";
    if (![nb isKindOfClass:[NSString class]]) nb = @"";
    return [na localizedCaseInsensitiveCompare:nb];
  }];

  if (psSpecCls && [psSpecCls respondsToSelector:groupSel]) {
    NSString *header = loaded.count > 0 ? @"Tweaks" : @"No Tweak Preferences";
    id grp = ((id (*)(id, SEL, id))objc_msgSend)(psSpecCls, groupSel, header);
    if (grp) [loaded insertObject:grp atIndex:0];
  }

  if (iv) object_setIvar(self, iv, loaded);
  return loaded;
}

static void idroid_tweaks_dismiss(id self, SEL _cmd, id sender) {
  (void)_cmd;
  (void)sender;
  if ([self isKindOfClass:[UIViewController class]]) {
    [(UIViewController *)self dismissViewControllerAnimated:YES completion:nil];
  }
}

static Class ensureTweaksListControllerClass(void) {
  ensurePreferencesFrameworksLoaded();
  Class existing = NSClassFromString(@"IDroidTweaksListController");
  if (existing) return existing;
  Class base = NSClassFromString(@"PSListController");
  if (!base) return nil;
  Class cls = objc_allocateClassPair(base, "IDroidTweaksListController", 0);
  if (!cls) return nil;
  class_addMethod(cls, NSSelectorFromString(@"specifiers"), (IMP)idroid_tweaks_specifiers, "@@:");
  class_addMethod(cls, NSSelectorFromString(@"idroidDismiss:"), (IMP)idroid_tweaks_dismiss,
                  "v@:@");
  objc_registerClassPair(cls);
  return cls;
}

static UIWindow *activePreferencesWindow(void) {
  UIApplication *app = [UIApplication sharedApplication];
  for (UIScene *scene in app.connectedScenes) {
    if (![scene isKindOfClass:[UIWindowScene class]]) continue;
    UIWindowScene *ws = (UIWindowScene *)scene;
    for (UIWindow *w in ws.windows) {
      if (w.isKeyWindow && !w.hidden && w.rootViewController) return w;
    }
    for (UIWindow *w in ws.windows) {
      if (!w.hidden && w.rootViewController) return w;
    }
  }
  return nil;
}

static UIViewController *topViewController(UIViewController *root) {
  UIViewController *cur = root;
  while (cur.presentedViewController && !cur.presentedViewController.isBeingDismissed) {
    cur = cur.presentedViewController;
  }
  return cur;
}

@interface IDroidTweaksLauncher : NSObject
@property(nonatomic, assign) BOOL customPosition;
+ (instancetype)shared;
- (void)installButtonIfNeeded;
- (void)openTweaks:(id)sender;
- (void)handlePan:(UIPanGestureRecognizer *)pan;
@end

@implementation IDroidTweaksLauncher

+ (instancetype)shared {
  static IDroidTweaksLauncher *inst = nil;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    inst = [[IDroidTweaksLauncher alloc] init];
  });
  return inst;
}

- (void)installButtonIfNeeded {
  if (!hasPreferenceLoaderEntries()) return;
  UIWindow *win = activePreferencesWindow();
  if (!win) return;
  UIView *existing = [win viewWithTag:kButtonTag];
  if (existing) {
    [win bringSubviewToFront:existing];
    return;
  }

  UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
  btn.tag = kButtonTag;
  [btn setTitle:@"Tweaks" forState:UIControlStateNormal];
  [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
  btn.titleLabel.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightSemibold];
  btn.backgroundColor = [UIColor colorWithRed:0.04 green:0.52 blue:1.0 alpha:0.90];
  btn.layer.cornerRadius = 16.0;
  btn.layer.shadowColor = [UIColor blackColor].CGColor;
  btn.layer.shadowOpacity = 0.28;
  btn.layer.shadowRadius = 6.0;
  btn.layer.shadowOffset = CGSizeMake(0, 2);
  btn.autoresizingMask =
      UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleBottomMargin;

  UIEdgeInsets safe = win.safeAreaInsets;
  CGFloat w = 82.0, h = 32.0;
  CGFloat x = MAX(safe.left + 12.0, win.bounds.size.width - safe.right - w - 14.0);
  CGFloat y = MAX(safe.top + 8.0, 14.0);
  btn.frame = CGRectMake(x, y, w, h);

  [btn addTarget:self action:@selector(openTweaks:) forControlEvents:UIControlEventTouchUpInside];
  UIPanGestureRecognizer *pan =
      [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
  [btn addGestureRecognizer:pan];

  [win addSubview:btn];
  [win bringSubviewToFront:btn];
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
  UIView *v = pan.view;
  UIView *sup = v.superview;
  if (!v || !sup) return;
  CGPoint d = [pan translationInView:sup];
  [pan setTranslation:CGPointZero inView:sup];
  CGRect b = sup.bounds;
  UIEdgeInsets safe = sup.safeAreaInsets;
  CGFloat hw = v.bounds.size.width * 0.5;
  CGFloat hh = v.bounds.size.height * 0.5;
  CGFloat nx = MIN(MAX(v.center.x + d.x, safe.left + hw + 6.0), b.size.width - safe.right - hw - 6.0);
  CGFloat ny = MIN(MAX(v.center.y + d.y, safe.top + hh + 6.0), b.size.height - safe.bottom - hh - 6.0);
  v.center = CGPointMake(nx, ny);
  self.customPosition = YES;
}

- (void)openTweaks:(id)sender {
  (void)sender;
  UIWindow *win = activePreferencesWindow();
  if (!win || !win.rootViewController) return;
  UIViewController *presenter = topViewController(win.rootViewController);
  if ([presenter isKindOfClass:[UINavigationController class]]) {
    UIViewController *top = ((UINavigationController *)presenter).topViewController;
    if ([NSStringFromClass([top class]) isEqualToString:@"IDroidTweaksListController"]) return;
  }

  Class cls = ensureTweaksListControllerClass();
  if (!cls) return;
  UIViewController *vc = [[cls alloc] init];
  if (!vc) return;
  vc.title = @"Tweaks";
  vc.navigationItem.rightBarButtonItem =
      [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                    target:vc
                                                    action:NSSelectorFromString(@"idroidDismiss:")];
  UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
  nav.modalPresentationStyle = UIModalPresentationFormSheet;
  [presenter presentViewController:nav animated:YES completion:nil];
}

@end

__attribute__((constructor))
static void idroid_prefloader_init(void) {
  @autoreleasepool {
    NSString *proc = [NSProcessInfo processInfo].processName ?: @"";
    if (![proc isEqualToString:@"Preferences"]) return;
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserverForName:UIApplicationDidBecomeActiveNotification
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
                  (void)note;
                  [[IDroidTweaksLauncher shared] installButtonIfNeeded];
                }];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
                     [[IDroidTweaksLauncher shared] installButtonIfNeeded];
                   });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
                     [[IDroidTweaksLauncher shared] installButtonIfNeeded];
                   });
  }
}
