#import "AppDelegate.h"
#import "FFKernelExploit.h"
#import "FFWorseQuery.h"
#import "ZEXFileService.h"
#import "ZEXInjectorVC.h"
#import "ZXSecurity.h"
#import <BackgroundTasks/BackgroundTasks.h>

static NSString *const kJesterBgTaskId = @"com.jester.external.refresh";

@implementation AppDelegate

- (void)scheduleJesterBgRefresh {
    if (@available(iOS 13.0, *)) {
        BGAppRefreshTaskRequest *req = [[BGAppRefreshTaskRequest alloc] initWithIdentifier:kJesterBgTaskId];
        req.earliestBeginDate = [NSDate dateWithTimeIntervalSinceNow:5 * 60];
        NSError *err = nil;
        [[BGTaskScheduler sharedScheduler] submitTaskRequest:req error:&err];
    }
}

- (void)fetchNotificationsInBackgroundWithCompletion:(void(^)(BOOL hasNew))done {
    NSString *tsUrl = [NSString stringWithFormat:@"%@?t=%ld", ZXServerConfigURL(), (long)[[NSDate date] timeIntervalSince1970]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:tsUrl]];
    req.timeoutInterval = 12.0;
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalAndRemoteCacheData];
    [[ZXSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        if (!d || e) { if (done) done(NO); return; }
        NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        NSArray *notifs = [j[@"notifications"] isKindOfClass:NSArray.class] ? j[@"notifications"] : @[];
        if (notifs.count == 0) { if (done) done(NO); return; }
        NSMutableArray *seen = [[[NSUserDefaults standardUserDefaults] arrayForKey:@"jester_seen_notifs"] mutableCopy] ?: [NSMutableArray array];
        UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
        BOOL hasCaf = [[NSBundle mainBundle] pathForResource:@"jester_notif" ofType:@"caf"].length > 0;
        BOOL addedAny = NO;
        for (NSDictionary *n in notifs) {
            NSString *nid = [NSString stringWithFormat:@"%@", n[@"id"] ?: @""];
            if (!nid.length || [seen containsObject:nid]) continue;
            [seen addObject:nid];
            addedAny = YES;
            UNMutableNotificationContent *content = [UNMutableNotificationContent new];
            content.title = [n[@"title"] isKindOfClass:NSString.class] ? n[@"title"] : @"JESTER EXTERNAL";
            content.body = [n[@"body"] isKindOfClass:NSString.class] ? n[@"body"] : @"";
            content.sound = hasCaf ? [UNNotificationSound soundNamed:@"jester_notif.caf"] : [UNNotificationSound defaultSound];
            UNNotificationRequest *nr = [UNNotificationRequest requestWithIdentifier:[@"jester_" stringByAppendingString:nid] content:content trigger:[UNTimeIntervalNotificationTrigger triggerWithTimeInterval:0.5 repeats:NO]];
            [center addNotificationRequest:nr withCompletionHandler:nil];
        }
        if (addedAny) {
            if (seen.count > 50) [seen removeObjectsInRange:NSMakeRange(0, seen.count - 50)];
            [[NSUserDefaults standardUserDefaults] setObject:seen forKey:@"jester_seen_notifs"];
            [[NSUserDefaults standardUserDefaults] synchronize];
        }
        if (done) done(addedAny);
    }] resume];
}

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    ZXEnforceAntiTamper();
    
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
    center.delegate = self;
    [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert|UNAuthorizationOptionSound|UNAuthorizationOptionBadge) completionHandler:^(BOOL granted, NSError * _Nullable error) {}];
    [application setMinimumBackgroundFetchInterval:UIApplicationBackgroundFetchIntervalMinimum];
    if (@available(iOS 13.0, *)) {
        [[BGTaskScheduler sharedScheduler] registerForTaskWithIdentifier:kJesterBgTaskId usingQueue:nil launchHandler:^(BGTask * _Nonnull task) {
            [self scheduleJesterBgRefresh];
            __block BOOL finished = NO;
            task.expirationHandler = ^{ finished = YES; };
            [self fetchNotificationsInBackgroundWithCompletion:^(BOOL hasNew) {
                if (!finished) {
                    finished = YES;
                    [task setTaskCompletedWithSuccess:YES];
                }
            }];
        }];
        [self scheduleJesterBgRefresh];
    }
    
    // Initialize new worse_query / FFKernelExploit backend
    FFKernelExploitPrepareAsync();
    ZXPrewarmContainersAsync();
    
    UIColor *bg = [UIColor colorWithRed:.04 green:.01 blue:.02 alpha:1];
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.backgroundColor = bg;
    ZEXInjectorVC *vc = [[ZEXInjectorVC alloc] init];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];
    self.window.backgroundColor = bg;
    return YES;
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions options))completionHandler {
    if (@available(iOS 14.0, *)) {
        completionHandler(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionSound | UNNotificationPresentationOptionList);
    } else {
        completionHandler(UNNotificationPresentationOptionAlert | UNNotificationPresentationOptionSound);
    }
}

- (void)applicationDidBecomeActive:(UIApplication *)application {
    ZXEnforceAntiTamper();
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    [self scheduleJesterBgRefresh];
}

- (void)application:(UIApplication *)application performFetchWithCompletionHandler:(void (^)(UIBackgroundFetchResult))completionHandler {
    [self fetchNotificationsInBackgroundWithCompletion:^(BOOL hasNew) {
        completionHandler(hasNew ? UIBackgroundFetchResultNewData : UIBackgroundFetchResultNoData);
    }];
}

@end
