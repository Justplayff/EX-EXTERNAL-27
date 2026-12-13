#import "FFWorseQuery.h"
#import "FFWorseQueryPolicy.h"
#import "vendor/worse_query/worse_query.h"
#import "vendor/wq_backend/WQAccess.h"
#import "vendor/wq_backend/WQLaunchServices.h"
#import "vendor/robo_exploit/bad_query.h"
#import "vendor/robo_exploit/mcm_bridge.h"
#import <dlfcn.h>
#import <objc/message.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>

static NSRecursiveLock *FFWQLock;
static NSMutableDictionary<NSString *, NSNumber *> *FFWQHandles;
static NSString *FFWQGroup;
static NSString *FFWQLibrary;
static NSString *FFWQFailure;
static BOOL FFWQAttempted;
static BOOL FFWQActive;

static void FFWQInitialize(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        FFWQLock = [NSRecursiveLock new];
        FFWQHandles = [NSMutableDictionary dictionary];
    });
}

BOOL FFWorseQuerySupported(void) {
    NSOperatingSystemVersion v = NSProcessInfo.processInfo.operatingSystemVersion;
    char build[128] = {0};
    size_t size = sizeof(build) - 1;
    sysctlbyname("kern.osversion", build, &size, NULL, 0);
    return FFWorseQueryVersionSupported(v.majorVersion, v.minorVersion, v.patchVersion, build);
}

static NSArray<NSString *> *FFWQAppGroups(void) {
    NSMutableOrderedSet<NSString *> *groups = [NSMutableOrderedSet orderedSet];
    // Prefer actual signed entitlements from provisioning profile first.
    CFTypeRef (*createTask)(CFAllocatorRef) = dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf");
    CFTypeRef (*copyEntitlement)(CFTypeRef, CFStringRef, CFErrorRef *) =
        dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
    CFTypeRef task = createTask ? createTask(kCFAllocatorDefault) : NULL;
    if (task && copyEntitlement) {
        CFTypeRef value = copyEntitlement(task, CFSTR("com.apple.security.application-groups"), NULL);
        if (value) {
            if (CFGetTypeID(value) == CFArrayGetTypeID()) {
                BOOL hasDefaultGroup = NO;
                for (id group in (__bridge NSArray *)value) {
                    if ([group isKindOfClass:NSString.class] && [group hasPrefix:@"group."]) {
                        if ([group isEqualToString:@"group.com.justplayff.app"]) {
                            hasDefaultGroup = YES;
                        } else {
                            [groups addObject:group];
                        }
                    }
                }
                if (hasDefaultGroup) [groups addObject:@"group.com.justplayff.app"];
            }
            CFRelease(value);
        }
    }
    if (task) CFRelease(task);
    id configured = [NSBundle.mainBundle objectForInfoDictionaryKey:@"FFWorseQueryAppGroup"];
    if ([configured isKindOfClass:NSString.class] && [configured hasPrefix:@"group."])
        [groups addObject:configured];
    return groups.array;
}

static BOOL FFWQPathExists(NSString *path) {
    struct stat st;
    return lstat(path.fileSystemRepresentation, &st) == 0;
}

// The upstream primitive temporarily replaces App Group Library/Caches.
// Preserve existing caches and recover them after an interrupted previous query.
static BOOL FFWQRestoreCaches(NSString *caches, NSString *backup) {
    if (!FFWQPathExists(backup)) return YES;
    struct stat st;
    if (lstat(caches.fileSystemRepresentation, &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            unlink(caches.fileSystemRepresentation);
        } else {
            [NSFileManager.defaultManager removeItemAtPath:caches error:nil];
        }
    }
    NSError *error = nil;
    if (![NSFileManager.defaultManager moveItemAtPath:backup toPath:caches error:&error]) {
        FFWQFailure = [@"App Group cache restore failed: " stringByAppendingString:error.localizedDescription ?: @"unknown"];
        return NO;
    }
    return YES;
}

BOOL FFWorseQueryPrepare(void) {
    if (!FFWorseQuerySupported()) return NO;
    FFWQInitialize();
    [FFWQLock lock];
    @try {
        if (FFWQAttempted) return FFWQGroup.length > 0 || FFWQActive;
        FFWQAttempted = YES;
        int directFd = open("/private/var/mobile/Containers/Data/Application", O_RDONLY | O_CLOEXEC);
        if (directFd >= 0) {
            close(directFd);
            FFWQActive = YES;
            FFWQFailure = nil;
            return YES;
        }
        NSFileManager *files = NSFileManager.defaultManager;
        NSArray<NSString *> *allGroups = FFWQAppGroups();
        int nilCount = 0;
        int mkErrCount = 0;
        for (NSString *group in allGroups) {
            NSURL *root = [files containerURLForSecurityApplicationGroupIdentifier:group];
            if (!root) { nilCount++; continue; } // An Info.plist value alone does not grant an entitlement.
            NSString *library = [root.path stringByAppendingPathComponent:@"Library"];
            if (![files createDirectoryAtPath:library withIntermediateDirectories:YES attributes:nil error:nil]) { mkErrCount++; continue; }
            NSString *caches = [library stringByAppendingPathComponent:@"Caches"];
            NSString *backup = [library stringByAppendingPathComponent:@".ffcachemanager-wq-caches-backup"];
            if (!FFWQRestoreCaches(caches, backup)) return NO;
            FFWQGroup = group;
            FFWQLibrary = library;
            FFWQFailure = nil;
            wq_set_container_list_provider(wq_ls_container_paths);
            wq_set_container_label_resolver(wq_bundle_id_for_container);
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                if (!wq_display_names_loaded()) wq_load_display_names();
            });
            return YES;
        }
        FFWQFailure = [NSString stringWithFormat:@"worse_query needs a provisioned App Group (g=%lu nil=%d mk=%d). Enable App Groups when signing.", (unsigned long)allGroups.count, nilCount, mkErrCount];
        return NO;
    } @finally {
        [FFWQLock unlock];
    }
}

static BOOL FFWQCanOpen(NSString *path) {
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NO;
    close(fd);
    return YES;
}

static int64_t FFWQQueryPreservingCaches(NSString *path, BOOL alternate, BOOL allowMissing) {
    NSFileManager *files = NSFileManager.defaultManager;
    NSString *caches = [FFWQLibrary stringByAppendingPathComponent:@"Caches"];
    NSString *backup = [FFWQLibrary stringByAppendingPathComponent:@".ffcachemanager-wq-caches-backup"];
    if (!FFWQRestoreCaches(caches, backup)) {
        [files removeItemAtPath:backup error:nil];
    }
    BOOL saved = FFWQPathExists(caches);
    if (saved) {
        [files removeItemAtPath:backup error:nil];
        if (![files moveItemAtPath:caches toPath:backup error:nil]) {
            [files removeItemAtPath:caches error:nil];
            saved = NO;
        }
    }
    __block int64_t handle = -1;
    @try {
        handle = worse_query(path, FFWQGroup, alternate, allowMissing);
    } @finally {
        // upstream also cleans up on success; cover its early-return paths.
        struct stat st;
        if (lstat(caches.fileSystemRepresentation, &st) == 0 && S_ISLNK(st.st_mode))
            unlink(caches.fileSystemRepresentation);
        if (saved && !FFWQRestoreCaches(caches, backup)) {
            worse_query_release(handle);
            handle = -9;
        }
    }
    return handle;
}

int64_t FFWorseQueryGrantPath(NSString *rawPath, BOOL allowMissing) {
    if (!rawPath.length || !rawPath.isAbsolutePath || !FFWorseQueryPrepare()) return -1;
    NSString *path = rawPath.stringByStandardizingPath;
    if ([path hasPrefix:@"/var/"]) path = [@"/private" stringByAppendingString:path];
    int directAppsFd = open("/private/var/mobile/Containers/Data/Application", O_RDONLY | O_CLOEXEC);
    if (directAppsFd >= 0) {
        close(directAppsFd);
        return 0;
    }
    FFWQInitialize();
    [FFWQLock lock];
    @try {
        NSNumber *cached = FFWQHandles[path];
        if (cached && FFWQCanOpen(path)) return cached.longLongValue;
        if (cached) {
            worse_query_release(cached.longLongValue);
            [FFWQHandles removeObjectForKey:path];
        }
        // Use WQFiles-main 27.2.1 WQAccess backend (safe Caches swap + recovery + 192-grant LRU).
        NSString *grantTarget = path;
        if (allowMissing && !FFWQPathExists(grantTarget)) {
            NSString *probe = [grantTarget stringByDeletingLastPathComponent];
            while (probe.length > 1 && !FFWQPathExists(probe)) {
                if ([probe isEqualToString:@"/private/var/mobile/Containers/Data/Application"]) break;
                probe = [probe stringByDeletingLastPathComponent];
            }
            if (probe.length > 1 && ![probe isEqualToString:@"/private/var/mobile/Containers/Data/Application"]) {
                grantTarget = probe;
            }
        }
        if (wq_grant(grantTarget)) {
            FFWQActive = FFWQActive || FFWQCanOpen(grantTarget);
            FFWQHandles[path] = @(0);
            return 0;
        }
        // Repair dirty App Group Caches (e.g. after overnight kill/crash) and retry once.
        NSString *resetErr = nil;
        if (wq_reset_access_cache(&resetErr) && wq_grant(grantTarget)) {
            FFWQActive = FFWQActive || FFWQCanOpen(grantTarget);
            FFWQHandles[path] = @(0);
            return 0;
        }
        // Fallback to direct worse_query preserving caches if WQAccess returned NO.
        int64_t lastH = -99;
        if (FFWQGroup.length > 0 && FFWQLibrary.length > 0) {
            BOOL alternate = NSProcessInfo.processInfo.operatingSystemVersion.majorVersion == 26;
            int64_t h = FFWQQueryPreservingCaches(grantTarget, alternate, allowMissing);
            if (h >= 0 && FFWQPathExists(grantTarget) && !FFWQCanOpen(grantTarget)) {
                worse_query_release(h);
                h = -8;
            }
            if (h < 0 && h != -1 && h != -2 && h != -9) {
                h = FFWQQueryPreservingCaches(grantTarget, !alternate, allowMissing);
                if (h >= 0 && FFWQPathExists(grantTarget) && !FFWQCanOpen(grantTarget)) {
                    worse_query_release(h);
                    h = -8;
                }
            }
            lastH = h;
            if (h >= 0) {
                FFWQHandles[path] = @(h);
                FFWQActive = FFWQActive || FFWQCanOpen(grantTarget);
                return h;
            }
        }
        // Fallback to ROBO bad_query (mobilegestaltcache / group part_domain)
        int64_t bq = bad_query((char *)grantTarget.fileSystemRepresentation, allowMissing, NULL, false);
        if (bq < 0 && FFWQGroup.length > 0) {
            bq = bad_query((char *)grantTarget.fileSystemRepresentation, allowMissing, (char *)FFWQGroup.UTF8String, true);
        }
        if (bq >= 0 && (!FFWQPathExists(grantTarget) || FFWQCanOpen(grantTarget))) {
            FFWQHandles[path] = @(bq);
            FFWQActive = FFWQActive || FFWQCanOpen(grantTarget);
            return bq;
        }
        // Fallback to direct ancestor grant if already openable.
        for (NSString *ancestor in FFWQHandles) {
            if ([path hasPrefix:[ancestor stringByAppendingString:@"/"]] &&
                (FFWQCanOpen(path) || (allowMissing && FFWQCanOpen(ancestor))))
                return FFWQHandles[ancestor].longLongValue;
        }
        NSString *logTxt = wq_log_text() ?: @"";
        NSArray *lines = [logTxt componentsSeparatedByString:@"\n"];
        NSString *lastLine = @"";
        for (NSInteger idx = (NSInteger)lines.count - 1; idx >= 0; idx--) {
            NSString *ln = [lines[idx] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            if (ln.length > 0) { lastLine = ln; break; }
        }
        lastLine = [lastLine stringByReplacingOccurrencesOfString:@"/private/var/mobile/Containers/Shared/AppGroup/" withString:@"AG/"];
        FFWQFailure = [NSString stringWithFormat:@"Grant failed (h=%lld ex=%d %@ | %@)", (long long)lastH, FFWQPathExists(grantTarget), grantTarget.lastPathComponent ?: @"", lastLine];
        return -1;
    } @finally {
        [FFWQLock unlock];
    }
}

BOOL FFWorseQueryHasSandboxAccess(void) {
    FFWQInitialize();
    [FFWQLock lock];
    BOOL result = FFWQActive;
    [FFWQLock unlock];
    return result;
}

NSString *FFWorseQueryStatusText(void) {
    if (!FFWorseQuerySupported()) return @"WQ UNSUPPORTED IOS/BUILD";
    FFWQInitialize();
    [FFWQLock lock];
    NSString *result = !FFWQAttempted ? @"WQ IDLE" : !FFWQGroup.length ? @"WQ SETUP FAILED"
        : FFWQActive ? @"WQ GRANTS ACTIVE" : @"WQ READY TO QUERY";
    [FFWQLock unlock];
    return result;
}

NSString *FFWorseQueryFailureReason(void) {
    FFWQInitialize();
    [FFWQLock lock];
    NSString *result = FFWQFailure ?: @"worse_query did not provide verified access to the selected container.";
    [FFWQLock unlock];
    return result;
}

NSString *FFWorseQueryDebugInfo(void) {
    FFWQInitialize();
    [FFWQLock lock];
    NSString *grp = FFWQGroup ?: @"none";
    NSString *lib = FFWQLibrary ?: @"none";
    BOOL libW = FFWQLibrary ? [NSFileManager.defaultManager isWritableFileAtPath:FFWQLibrary] : NO;
    NSString *caches = FFWQLibrary ? [FFWQLibrary stringByAppendingPathComponent:@"Caches"] : nil;
    struct stat st;
    NSString *cState = @"none";
    if (caches && lstat(caches.fileSystemRepresentation, &st) == 0) {
        cState = S_ISLNK(st.st_mode) ? @"link" : (S_ISDIR(st.st_mode) ? @"dir" : @"file");
    }
    [FFWQLock unlock];
    return [NSString stringWithFormat:@"g=%@ w=%d c=%@ (%@)", grp, libW, cState, lib.lastPathComponent];
}

NSString *FFWorseQueryDataContainerCandidate(NSString *identifier) {
    if (!identifier.length || !FFWorseQueryPrepare()) return nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        dlopen("/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices", RTLD_LAZY);
        dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_LAZY);
    });
    Class proxyClass = NSClassFromString(@"LSApplicationProxy");
    SEL lookup = NSSelectorFromString(@"applicationProxyForIdentifier:");
    if ([proxyClass respondsToSelector:lookup]) {
        id proxy = ((id (*)(id, SEL, id))objc_msgSend)(proxyClass, lookup, identifier);
        SEL dataURL = NSSelectorFromString(@"dataContainerURL");
        if ([proxy respondsToSelector:dataURL]) {
            id value = ((id (*)(id, SEL))objc_msgSend)(proxy, dataURL);
            if ([value isKindOfClass:NSURL.class] && [(NSURL *)value isFileURL]) {
                NSString *path = [(NSURL *)value path].stringByStandardizingPath;
                if ([path hasPrefix:@"/var/"]) path = [@"/private" stringByAppendingString:path];
                struct stat st;
                if ([path.stringByDeletingLastPathComponent isEqualToString:@"/private/var/mobile/Containers/Data/Application"] &&
                    [[NSUUID alloc] initWithUUIDString:path.lastPathComponent] &&
                    lstat(path.fileSystemRepresentation, &st) == 0) {
                    return path;
                }
            }
        }
    }
    // ROBO container_object_get_path + container_object_get_identifier index (works on iOS 27.2.1!)
    static NSDictionary<NSString *, NSString *> *roboIdToPath = nil;
    static NSTimeInterval roboAt = 0;
    static NSObject *roboLock = nil;
    static dispatch_once_t roboOnce;
    dispatch_once(&roboOnce, ^{ roboLock = [NSObject new]; });
    @synchronized (roboLock) {
        NSTimeInterval now = NSDate.date.timeIntervalSinceReferenceDate;
        if (!roboIdToPath || now - roboAt > 60.0) {
            NSMutableDictionary<NSString *, NSString *> *map = [NSMutableDictionary dictionary];
            void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
            if (mgr) {
                void *(*q_create)(void) = dlsym(mgr, "container_query_create");
                void (*q_set_class)(void *, uint64_t) = dlsym(mgr, "container_query_set_class");
                bool (*q_iter)(void *, bool (^)(void *)) = dlsym(mgr, "container_query_iterate_results_sync");
                void (*q_free)(void *) = dlsym(mgr, "container_query_free");
                const char *(*getPath)(void *) = dlsym(mgr, "container_object_get_path");
                const char *(*getIdent)(void *) = dlsym(mgr, "container_object_get_identifier");
                if (!getIdent) getIdent = dlsym(mgr, "container_result_get_identifier");
                if (q_create && q_set_class && q_iter && q_free && getPath && getIdent) {
                    const uint64_t classes[] = { 2, 0, 5, 7, 8, 10, 11, 13 };
                    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
                        void *q = q_create();
                        if (!q) continue;
                        q_set_class(q, classes[i]);
                        __block NSUInteger cnt = 0;
                        q_iter(q, ^bool(void *obj) {
                            const char *rp = getPath(obj);
                            const char *ri = getIdent(obj);
                            if (rp && ri) {
                                NSString *p = [NSString stringWithUTF8String:rp].stringByStandardizingPath;
                                if ([p hasPrefix:@"/var/"]) p = [@"/private" stringByAppendingString:p];
                                NSString *bid = [NSString stringWithUTF8String:ri];
                                struct stat st;
                                if (p.length && bid.length && !map[bid] &&
                                    [p.stringByDeletingLastPathComponent isEqualToString:@"/private/var/mobile/Containers/Data/Application"] &&
                                    [[NSUUID alloc] initWithUUIDString:p.lastPathComponent] &&
                                    lstat(p.fileSystemRepresentation, &st) == 0) {
                                    map[bid] = p;
                                }
                                cnt++;
                            }
                            return cnt < 4096;
                        });
                        q_free(q);
                    }
                }
            }
            roboIdToPath = [map copy];
            roboAt = now;
        }
        NSString *roboCand = roboIdToPath[identifier];
        if (roboCand.length > 0 &&
            [roboCand.stringByDeletingLastPathComponent isEqualToString:@"/private/var/mobile/Containers/Data/Application"] &&
            [[NSUUID alloc] initWithUUIDString:roboCand.lastPathComponent]) {
            return roboCand;
        }
    }

    // iOS 27.2+ / 27.2.1 fallback: resolve container UUID from lsd CSStore2 database via WQLaunchServices.
    static NSObject *lsDiscoverLock;
    static dispatch_once_t lsOnce;
    dispatch_once(&lsOnce, ^{ lsDiscoverLock = [NSObject new]; });
    NSArray<NSString *> *lsPaths = wq_ls_container_paths(nil);
    if (lsPaths.count < 2) {
        @synchronized (lsDiscoverLock) {
            lsPaths = wq_ls_container_paths(nil);
            if (lsPaths.count < 2) {
                NSString *store = wq_find_ls_store_fast();
                if (store.length > 0) {
                    lsPaths = wq_ls_container_paths(store);
                }
            }
        }
    }
    for (NSString *p in lsPaths) {
        NSString *bid = wq_bundle_id_for_container(p);
        if (bid && [bid isEqualToString:identifier]) {
            NSString *norm = p.stringByStandardizingPath;
            if ([norm hasPrefix:@"/var/"]) norm = [@"/private" stringByAppendingString:norm];
            struct stat st;
            if ([norm.stringByDeletingLastPathComponent isEqualToString:@"/private/var/mobile/Containers/Data/Application"] &&
                [[NSUUID alloc] initWithUUIDString:norm.lastPathComponent] &&
                lstat(norm.fileSystemRepresentation, &st) == 0) {
                return norm;
            }
        }
    }
    return nil;
}
