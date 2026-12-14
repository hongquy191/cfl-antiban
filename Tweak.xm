#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <sys/stat.h>
#import <sys/statfs.h>
#import <sys/mount.h>
#import <sys/sysctl.h>
#import <sys/ptrace.h>
#import <mach-o/dyld.h>
#import <AdSupport/AdSupport.h>
#import <dlfcn.h>
#import <unistd.h>
#import <dirent.h>
#import <string.h>
#import <stdlib.h>

#if __has_include(<Orion/Orion.h>)
#import <Orion/Orion.h>
#endif

#define CFL_DEBUG_LOG 0
#define CFL_STABLE_ID 0

#if CFL_DEBUG_LOG
#define LOG(fmt, ...) NSLog(@"[CFLAntiBan] " fmt, ##__VA_ARGS__)
#else
#define LOG(fmt, ...)
#endif

static NSString * const kHiddenPaths[] = {
    @"/var/jb", @"/private/var/jb",
    @"/.procursus_strapped", @"/.installed_unc0ver", @"/.installed_taurine",
    @"/usr/lib/libsubstrate.dylib", @"/usr/lib/libsubstitute.dylib",
    @"/usr/lib/substitute-inserter.dylib", @"/usr/lib/libhooker.dylib",
    @"/usr/lib/libellekit.dylib", @"/usr/lib/TweakInject",
    @"/usr/libexec/ssh-keysign", @"/usr/sbin/sshd", @"/usr/bin/ssh",
    @"/bin/bash", @"/bin/sh", @"/etc/apt", @"/etc/ssh",
    @"/var/lib/dpkg", @"/var/lib/apt", @"/var/lib/cydia", @"/var/cache/apt",
    @"/var/log/apt", @"/var/stash",
    @"/Applications/Cydia.app", @"/Applications/Sileo.app",
    @"/Applications/Zebra.app", @"/Applications/Filza.app",
    @"/Applications/Unc0ver.app", @"/Applications/Dopamine.app",
    @"/Library/MobileSubstrate", @"/Library/dpkg", @"/Library/Themes",
    @"/var/mobile/Library/Cydia", @"/var/mobile/Library/Sileo",
    @"/var/mobile/Library/Preferences/com.saurik.Cydia.plist",
    @"/usr/share/jailbreak",
    @"/var/mobile/Library/Preferences/com.esign",
    @"/var/mobile/Media/Esign",
    NULL
};

static NSString * const kHiddenProcs[] = {
    @"Cydia", @"Sileo", @"Zebra", @"sshd", @"ssh", @"bash",
    @"Filza", @"Esign", @"esign", @"TrollStore", @"TrollStoreHelper",
    @"unc0ver", @"Dopamine", @"palera1n", @"jailbreakd", @"ellekitd",
    @"tweakinjectd", @"MobileSubstrate", @"substitute",
    NULL
};

static NSString * const kHiddenSchemes[] = {
    @"cydia", @"sileo", @"zbra", @"zbra2", @"filza", @"activator",
    @"trollstore", @"undecimus", @"procursus", @"substitute",
    NULL
};

static BOOL isHiddenPath(NSString *path) {
    if (!path.length) return NO;
    NSString *p = path;
    if ([p hasPrefix:@"/private/"]) p = [p substringFromIndex:8];
    for (int i = 0; kHiddenPaths[i]; i++) {
        NSString *h = kHiddenPaths[i];
        if ([p isEqualToString:h] || [p hasPrefix:h]) return YES;
    }
    return NO;
}

static BOOL isHiddenPathC(const char *path) {
    if (!path) return NO;
    return isHiddenPath([NSString stringWithUTF8String:path]);
}

static BOOL isHiddenProc(const char *comm) {
    if (!comm) return NO;
    NSString *c = [NSString stringWithUTF8String:comm];
    for (int i = 0; kHiddenProcs[i]; i++)
        if ([c isEqualToString:kHiddenProcs[i]]) return YES;
    return NO;
}

static NSString *newUUID(void) {
    CFUUIDRef u = CFUUIDCreate(kCFAllocatorDefault);
    NSString *s = (__bridge_transfer NSString *)CFUUIDCreateString(kCFAllocatorDefault, u);
    CFRelease(u);
    return s;
}

static NSUUID *fakeVendorID(void) {
    static NSUUID *vid = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ vid = [NSUUID UUID]; });
    return vid;
}

static void fillFakeStat(struct stat *buf) {
    memset(buf, 0, sizeof(*buf));
    buf->st_mode  = S_IFDIR | 0755;
    buf->st_size  = 4096;
    buf->st_nlink = 1;
}

%hookf(int, stat, const char *path, struct stat *buf) {
    if (isHiddenPathC(path) && buf) { fillFakeStat(buf); return 0; }
    return %orig;
}

%hookf(int, stat$INODE64, const char *path, struct stat *buf) {
    if (isHiddenPathC(path) && buf) { fillFakeStat(buf); return 0; }
    return %orig;
}

%hookf(int, lstat, const char *path, struct stat *buf) {
    if (isHiddenPathC(path) && buf) { fillFakeStat(buf); return 0; }
    return %orig;
}

%hookf(int, lstat$INODE64, const char *path, struct stat *buf) {
    if (isHiddenPathC(path) && buf) { fillFakeStat(buf); return 0; }
    return %orig;
}

%hookf(int, access, const char *path, int mode) {
    if (isHiddenPathC(path)) return 0;
    return %orig;
}

%hookf(FILE *, fopen, const char *path, const char *mode) {
    FILE *f = %orig;
    if (!f && isHiddenPathC(path)) return fopen("/dev/null", "r");
    return f;
}

%hookf(DIR *, opendir, const char *path) {
    if (isHiddenPathC(path)) return NULL;
    return %orig;
}

%hookf(int, statfs, const char *path, struct statfs *buf) {
    int r = %orig;
    if (r == 0 && buf && path && (!strcmp(path, "/") || !strcmp(path, "/private")))
        buf->f_flags |= MNT_RDONLY;
    return r;
}

%hookf(int, statfs$INODE64, const char *path, struct statfs *buf) {
    int r = %orig;
    if (r == 0 && buf && path && (!strcmp(path, "/") || !strcmp(path, "/private")))
        buf->f_flags |= MNT_RDONLY;
    return r;
}

%hook NSFileManager
- (BOOL)fileExistsAtPath:(NSString *)path {
    if (isHiddenPath(path)) return NO;
    return %orig;
}
- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDir {
    if (isHiddenPath(path)) { if (isDir) *isDir = YES; return NO; }
    return %orig;
}
- (BOOL)isWritableFileAtPath:(NSString *)path {
    if (isHiddenPath(path)) return NO;
    return %orig;
}
- (NSArray *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)err {
    NSArray *a = %orig;
    if (!a || !path.length) return a;
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *e in a) {
        NSString *full = [path stringByAppendingPathComponent:e];
        if (!isHiddenPath(full)) [out addObject:e];
    }
    return out;
}
%end

static BOOL hiddenImage(const char *n) {
    if (!n) return NO;
    static const char *keys[] = {
        "CFLAntiBan", "libsubstrate", "Substrate", "TweakInject",
        "libhooker", "ellekit", "Orion", "substitute", "libblackjack", NULL
    };
    for (int i = 0; keys[i]; i++) if (strstr(n, keys[i])) return YES;
    return NO;
}

%hookf(const char *, _dyld_get_image_name, uint32_t index) {
    const char *n = %orig;
    if (!hiddenImage(n)) return n;
    uint32_t total = _dyld_image_count();
    for (uint32_t j = index + 1; j < total; j++) {
        const char *m = %orig(j);
        if (m && !hiddenImage(m)) return m;
    }
    return n;
}

%hookf(char *, getenv, const char *name) {
    if (name) {
        if (!strcmp(name, "DYLD_INSERT_LIBRARIES") ||
            !strcmp(name, "DYLD_FRAMEWORK_PATH") ||
            !strcmp(name, "DYLD_LIBRARY_PATH") ||
            !strcmp(name, "DYLD_FALLBACK_FRAMEWORK_PATH"))
            return NULL;
    }
    return %orig;
}

%hook NSProcessInfo
- (NSDictionary *)environment {
    NSMutableDictionary *d = [%orig mutableCopy];
    [d removeObjectForKey:@"DYLD_INSERT_LIBRARIES"];
    [d removeObjectForKey:@"DYLD_FRAMEWORK_PATH"];
    [d removeObjectForKey:@"DYLD_LIBRARY_PATH"];
    return d;
}
- (NSString *)globallyUniqueString {
    return [NSString stringWithFormat:@"%@-%@-%u",
            newUUID(), [[NSUUID UUID] UUIDString], arc4random()];
}
%end

%hookf(int, sysctl, int *name, u_int namelen, void *oldp, size_t *oldlenp,
       void *newp, size_t newlen) {
    int r = %orig;
    if (r != 0 || !oldp || !oldlenp) return r;
    if (namelen < 3 || name[0] != CTL_KERN || name[1] != KERN_PROC) return r;
    if (name[2] != KERN_PROC_ALL) return r;

    struct kinfo_proc *list = (struct kinfo_proc *)oldp;
    size_t count = *oldlenp / sizeof(struct kinfo_proc);
    size_t out = 0;
    for (size_t i = 0; i < count; i++) {
        if (isHiddenProc(list[i].kp_proc.p_comm)) continue;
        if (out != i) list[out] = list[i];
        out++;
    }
    *oldlenp = out * sizeof(struct kinfo_proc);
    return r;
}

%hook UIApplication
- (BOOL)canOpenURL:(NSURL *)url {
    if (url.scheme && [kHiddenSchemes containsObject:url.scheme.lowercaseString])
        return NO;
    return %orig;
}
%end

%hook UIDevice
- (NSUUID *)identifierForVendor {
    return fakeVendorID();
}
- (NSString *)name {
    return @"iPhone";
}
%end

%hook ASIdentifierManager
- (NSUUID *)advertisingIdentifier {
    return fakeVendorID();
}
- (BOOL)isAdvertisingTrackingEnabled {
    return YES;
}
%end

%ctor {
    @autoreleasepool {
#if __has_include(<Orion/Orion.h>)
        OrionInit();
#endif
        ptrace(PT_DENY_ATTACH, 0, 0, 0);
        LOG(@"loaded into %@", [[NSBundle mainBundle] bundleIdentifier]);
    }
}
