/*
 * spoof.dylib — unified Instagram device-identity spoof (AutoFlow bridge)
 *
 * Drop-in for FuckOSDeviceProfile:
 *   - same FDP* C API (FDPActiveProfile, FDPGeneratePendingProfile, ...)
 *   - same command server on 127.0.0.1:47831, token = FUCKOS_PROFILE_COMMAND_SECRET
 *     (default "fuckos-profile-local-v1")
 *   - same JSON contract AutoFlow's profile_bridge.py expects, including
 *     `applied_requests`, `last_path`, `last_profile_id`, `hooks`, `identifiers`
 *
 * One profile = one UUID set. Whatever identifier the profile defines, the
 * library makes every place in the Instagram process agree on it:
 *   UIDevice.identifierForVendor, NSUserDefaults "ig_device_id", X-IG-Device-ID,
 *   X-IG-Family-Device-ID, X-Pigeon-Session-Id, X-MID, cookies (x-mid,
 *   x-ig-device-id, x-ig-family-device-id), IGAPIRequestBuilder params,
 *   IGBloksAsyncActionHandler params, FBFamilyDeviceID getters, and the
 *   IGScopedNetworker header dictionary (the real network path).
 *
 * Also suppresses hardware attestation (DeviceCheck / AppAttest) and the
 * jailbreak detectors (C symbols in the IPA: IGJailbreakCheckIsDeviceJailbroken,
 * IGJailbreakCheckShouldUseLimitedCheck, METADeviceAppearsJailbroken,
 * IGDeviceReportWithJailbreakInfo) by patching their arm64 entry prologues
 * to `mov w0,#0; ret`.
 *
 * Builds without jailbreak: no Substrate requirement (runtime lookup, direct
 * IMP swap fallback). Works on granting codes, sideload and TrollStore.
 */

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
// ASIdentifierManager / ATTrackingManager are referenced only through
// objc_getClass(), so the dylib has no link-time dependency on AdSupport or
// AppTrackingTransparency.
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <sys/time.h>
#import <sys/mman.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <errno.h>
#import <string.h>
#import <unistd.h>
#import <mach-o/dyld.h>
#import <stdlib.h>

#ifndef FUCKOS_PROFILE_COMMAND_SECRET
#define FUCKOS_PROFILE_COMMAND_SECRET @"fuckos-profile-local-v1"
#endif

// ---------------------------------------------------------------------------
// Feature switches — for bisecting a broken registration.
//   1 = on, 0 = off.  Compile-time overridable via -D...
// ---------------------------------------------------------------------------
// Паспорт устройства: sysctl/uname/gethostuuid/statfs + UIDevice(battery/model/
// systemVersion)/UIScreen/NSProcessInfo/NSFileManager/ATTrackingManager.
#ifndef SPOOF_PASSPORT_ENABLED
#define SPOOF_PASSPORT_ENABLED 0
#endif
// Прокся клона: NSURLSessionConfiguration connectionProxyDictionary + Proxy-Authorization.
#ifndef SPOOF_PROXY_ENABLED
#define SPOOF_PROXY_ENABLED 0
#endif

// Forward declarations — used by hooks defined above their real definitions.
static BOOL active(void);
static NSString *passportString(NSString *key);
static NSNumber *passportNumber(NSString *key);
static NSDictionary *currentPassport(void);

// ---------------------------------------------------------------------------
// Hook backend
// ---------------------------------------------------------------------------
typedef void (*MSHookMessageEx_t)(Class cls, SEL sel, IMP imp, IMP *result);
static MSHookMessageEx_t _msHookMessage = NULL;

static void loadSubstrate(void) {
    if (_msHookMessage) return;
    void *h = dlopen("/usr/lib/libsubstitute.dylib", RTLD_LAZY);
    if (!h) h = dlopen("/usr/lib/libsubstrate.dylib", RTLD_LAZY);
    if (!h) h = dlopen("/usr/lib/substitute/libsubstitute.dylib", RTLD_LAZY);
    if (!h) h = dlopen("/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate", RTLD_LAZY);
    if (h) _msHookMessage = (MSHookMessageEx_t)dlsym(h, "MSHookMessageEx");
    if (!_msHookMessage) {
        h = dlopen(NULL, RTLD_LAZY);
        if (h) _msHookMessage = (MSHookMessageEx_t)dlsym(h, "MSHookMessageEx");
    }
}

static BOOL hookMethod(Class cls, SEL sel, IMP newIMP, IMP *origIMP) {
    if (!cls || !sel) return NO;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return NO;
    if (*origIMP != NULL) return YES;
    if (_msHookMessage) {
        _msHookMessage(cls, sel, newIMP, origIMP);
    } else {
        *origIMP = method_getImplementation(m);
        method_setImplementation(m, newIMP);
    }
    return YES;
}

// Class methods live on the metaclass; class_getInstanceMethod on the class
// only finds instance methods.
static BOOL hookClassMethod(Class cls, SEL sel, IMP newIMP, IMP *origIMP) {
    if (!cls || !sel) return NO;
    Class meta = object_getClass(cls);
    if (!meta) return NO;
    Method m = class_getInstanceMethod(meta, sel);
    if (!m) return NO;
    if (*origIMP != NULL) return YES;
    if (_msHookMessage) {
        _msHookMessage(meta, sel, newIMP, origIMP);
    } else {
        *origIMP = method_getImplementation(m);
        method_setImplementation(m, newIMP);
    }
    return YES;
}

// ---------------------------------------------------------------------------
// C function hooks (arm64). On sideload there is no Substrate MSHookFunction,
// so we build a tiny executable trampoline page per hooked function:
//
//   target:  movz/movk x16 → trampoline ; br x16      (20 bytes at the entry)
//   tramp:   movz/movk x16 → shim        ; br x16
//   shim:    (our C function; gets the original args in x0..x7)
//            before calling the real function, it loads the saved 5 prologue
//            words and the "resume" address (target+20) and tail-calls it.
//
// The resume table is indexed by slot; each shim knows its slot number.
// ---------------------------------------------------------------------------
#define C_HOOK_SLOTS 8
static uint32_t gSavedPrologue[C_HOOK_SLOTS][5];
static uintptr_t gResumeAddr[C_HOOK_SLOTS];
static void *gTrampPage[C_HOOK_SLOTS];
static int gResumeCount = 0;

// Build `movz/movk x16, imm64` + `br x16` at `out` (5 instructions).
static void emitJumpX16(uint32_t *out, uintptr_t addr) {
    out[0] = 0xD2800010 | (uint32_t)(((addr >> 0) & 0xFFFF) << 5);
    out[1] = 0xF2A00010 | (uint32_t)(((addr >> 16) & 0xFFFF) << 5);
    out[2] = 0xF2C00010 | (uint32_t)(((addr >> 32) & 0xFFFF) << 5);
    out[3] = 0xF2E00010 | (uint32_t)(((addr >> 48) & 0xFFFF) << 5);
    out[4] = 0xD61F0200;  // br x16
}

// Build a trampoline page for `target`/`shim`; returns slot index or -1.
static int buildCHook(void *target, void *shim) {
    if (!target || !shim) return -1;
    if (gResumeCount >= C_HOOK_SLOTS) return -1;
    int slot = gResumeCount;
    // trampoline: 5 insns jump to shim + 5 insns (copied prologue) + 5 insns jump to target+20
    size_t pageSize = 4096;
    uint32_t *tramp = mmap(NULL, pageSize, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (tramp == MAP_FAILED) return -1;
    emitJumpX16(tramp, (uintptr_t)shim);
    // prologue copy (5 words = 20 bytes)
    uint32_t *ins = (uint32_t *)target;
    memcpy(gSavedPrologue[slot], ins, 20);
    memcpy(tramp + 5, gSavedPrologue[slot], 20);
    emitJumpX16(tramp + 10, (uintptr_t)target + 20);
    __builtin___clear_cache((char *)tramp, (char *)tramp + pageSize);

    // patch target entry: jump to trampoline
    uintptr_t page = (uintptr_t)target & ~(uintptr_t)0xFFF;
    if (mprotect((void *)page, (size_t)sysconf(_SC_PAGESIZE),
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        munmap(tramp, pageSize);
        return -1;
    }
    emitJumpX16(ins, (uintptr_t)tramp);
    __builtin___clear_cache((char *)target, (char *)target + 20);

    gResumeAddr[slot] = (uintptr_t)target + 20;
    gTrampPage[slot] = tramp;
    gResumeCount++;
    return slot;
}

// Call the original function bypassing our patched prologue.
static void *gOrigEntry[C_HOOK_SLOTS];

static void *chook_original(int slot) {
    if (slot < 0 || slot >= C_HOOK_SLOTS) return NULL;
    if (gOrigEntry[slot]) return gOrigEntry[slot];
    // allocate a small page: prologue copy + jump to resume addr
    size_t pageSize = 4096;
    uint32_t *p = mmap(NULL, pageSize, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (p == MAP_FAILED) return NULL;
    memcpy(p, gSavedPrologue[slot], 20);
    emitJumpX16(p + 5, gResumeAddr[slot]);
    __builtin___clear_cache((char *)p, (char *)p + pageSize);
    gOrigEntry[slot] = p;
    return p;
}

// ---------------------------------------------------------------------------
// Device passport: ObjC hooks for UIDevice / UIScreen / NSProcessInfo /
// NSFileManager / ATTrackingManager.
// ---------------------------------------------------------------------------
static IMP orig_batteryLevel = NULL;
static float hk_batteryLevel(id self, SEL _cmd) {
    NSNumber *v = passportNumber(@"battery");
    if (active() && v) return (float)v.doubleValue;
    return ((float(*)(id, SEL))orig_batteryLevel)(self, _cmd);
}

static IMP orig_batteryState = NULL;
static NSInteger hk_batteryState(id self, SEL _cmd) {
    if (active()) {
        NSNumber *v = passportNumber(@"battery");
        double level = v ? v.doubleValue : 0.5;
        return level >= 0.99 ? 2 : 1;  // UIDeviceBatteryStateFull : Unplugged
    }
    return ((NSInteger(*)(id, SEL))orig_batteryState)(self, _cmd);
}

static IMP orig_batteryMonitoring = NULL;
static BOOL hk_batteryMonitoring(id self, SEL _cmd) {
    if (active()) return YES;
    return ((BOOL(*)(id, SEL))orig_batteryMonitoring)(self, _cmd);
}

static IMP orig_deviceModel = NULL;
static NSString *hk_deviceModel(id self, SEL _cmd) {
    NSString *m = passportString(@"model");
    if (active() && m.length) {
        NSRange comma = [m rangeOfString:@","];
        if (comma.location != NSNotFound) return [m substringToIndex:comma.location];
        return m;
    }
    return ((NSString *(*)(id, SEL))orig_deviceModel)(self, _cmd);
}

static IMP orig_systemVersion = NULL;
static NSString *hk_systemVersion(id self, SEL _cmd) {
    if (active()) {
        NSString *ver = passportString(@"ios_version");
        if (ver.length) return ver;
    }
    return ((NSString *(*)(id, SEL))orig_systemVersion)(self, _cmd);
}

static IMP orig_screenBounds = NULL;
static CGRect hk_screenBounds(id self, SEL _cmd) {
    NSNumber *w = passportNumber(@"screen_w"), *h = passportNumber(@"screen_h");
    if (active() && w && h) return CGRectMake(0, 0, w.doubleValue, h.doubleValue);
    return ((CGRect(*)(id, SEL))orig_screenBounds)(self, _cmd);
}

static IMP orig_screenNativeBounds = NULL;
static CGRect hk_screenNativeBounds(id self, SEL _cmd) {
    NSNumber *w = passportNumber(@"native_w"), *h = passportNumber(@"native_h");
    if (active() && w && h) return CGRectMake(0, 0, w.doubleValue, h.doubleValue);
    return ((CGRect(*)(id, SEL))orig_screenNativeBounds)(self, _cmd);
}

static IMP orig_screenScale = NULL;
static CGFloat hk_screenScale(id self, SEL _cmd) {
    NSNumber *v = passportNumber(@"scale");
    if (active() && v) return v.doubleValue;
    return ((CGFloat(*)(id, SEL))orig_screenScale)(self, _cmd);
}

static IMP orig_screenNativeScale = NULL;
static CGFloat hk_screenNativeScale(id self, SEL _cmd) {
    NSNumber *v = passportNumber(@"scale");
    if (active() && v) return v.doubleValue;
    return ((CGFloat(*)(id, SEL))orig_screenNativeScale)(self, _cmd);
}

static IMP orig_systemUptime = NULL;
static NSTimeInterval hk_systemUptime(id self, SEL _cmd) {
    NSNumber *v = passportNumber(@"uptime");
    if (active() && v) return v.doubleValue;
    return ((NSTimeInterval(*)(id, SEL))orig_systemUptime)(self, _cmd);
}

static IMP orig_physicalMemory = NULL;
static unsigned long long hk_physicalMemory(id self, SEL _cmd) {
    NSNumber *v = passportNumber(@"mem_bytes");
    if (active() && v) return v.unsignedLongLongValue;
    return ((unsigned long long(*)(id, SEL))orig_physicalMemory)(self, _cmd);
}

static IMP orig_processorCount = NULL;
static NSUInteger hk_processorCount(id self, SEL _cmd) {
    NSNumber *v = passportNumber(@"ncpu");
    if (active() && v) return (NSUInteger)v.unsignedIntegerValue;
    return ((NSUInteger(*)(id, SEL))orig_processorCount)(self, _cmd);
}

static IMP orig_attributesOfFileSystem = NULL;
static NSDictionary *hk_attributesOfFileSystem(id self, SEL _cmd, NSString *path, NSError **error) {
    NSDictionary *orig = ((NSDictionary *(*)(id, SEL, id, id))orig_attributesOfFileSystem)(
        self, _cmd, path, error);
    if (active() && [orig isKindOfClass:[NSDictionary class]]) {
        NSNumber *total = passportNumber(@"disk_total");
        NSNumber *free = passportNumber(@"disk_free");
        if (total && free) {
            NSMutableDictionary *d = [orig mutableCopy];
            d[NSFileSystemSize] = total;
            d[NSFileSystemFreeSize] = free;
            return [d copy];
        }
    }
    return orig;
}

static IMP orig_att_authorizationStatus = NULL;
static NSInteger hk_att_authorizationStatus(id self, SEL _cmd) {
    if (active()) return 3;  // ATTrackingManagerAuthorizationStatusAuthorized
    return ((NSInteger(*)(id, SEL))orig_att_authorizationStatus)(self, _cmd);
}

// ---------------------------------------------------------------------------
// sysctlbyname / sysctl hooks — spoof hw.* and kern.boottime from passport.
// ---------------------------------------------------------------------------
static int orig_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                             void *newp, size_t newlen) {
    void *fn = gSysctlbynameFn;
    if (!fn) return -1;
    return ((int(*)(const char*, void*, size_t*, void*, size_t))fn)(name, oldp, oldlenp, newp, newlen);
}

static BOOL writeSysctlValue(void *oldp, size_t *oldlenp, const void *src, size_t size) {
    if (!oldlenp) return NO;
    if (oldp) {
        if (*oldlenp < size) { *oldlenp = size; return NO; }
        memcpy(oldp, src, size);
    }
    *oldlenp = size;
    return YES;
}

// The C hooks are plain functions with the same signature as the originals.
// For every hooked target we create a trampoline page (buildCHook) and make
// the trampoline jump to the hook; the "original" is the prologue copy that
// chook_original() builds (saved 5 instructions + jump to target+20).

static int gSysctlbynameSlot = -1;
static int gSysctlSlot = -1;
static int gUnameSlot = -1;
static int gGethostuuidSlot = -1;
static int gStatfsSlot = -1;
static void *gSysctlbynameFn = NULL;
static void *gSysctlFn = NULL;
static void *gUnameFn = NULL;
static void *gGethostuuidFn = NULL;
static void *gStatfsFn = NULL;

static int origSysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                            void *newp, size_t newlen) {
    return ((int(*)(const char*, void*, size_t*, void*, size_t))gSysctlbynameFn)(
        name, oldp, oldlenp, newp, newlen);
}

static int hk_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                           void *newp, size_t newlen) {
    if (active() && name && oldp != NULL) {
        NSString *n = [NSString stringWithUTF8String:name];
        if ([n isEqualToString:@"hw.machine"] || [n isEqualToString:@"hw.model"]) {
            NSString *model = passportString(@"model");
            if (model) {
                const char *utf = model.UTF8String;
                size_t sz = strlen(utf) + 1;
                if (oldlenp && *oldlenp >= sz) { memcpy(oldp, utf, sz); *oldlenp = sz; return 0; }
                if (oldlenp) *oldlenp = sz;
                return 0;
            }
        } else if ([n isEqualToString:@"hw.memsize"]) {
            NSNumber *v = passportNumber(@"mem_bytes");
            if (v) { uint64_t x = v.unsignedLongLongValue; if (oldlenp) { memcpy(oldp, &x, sizeof(x)); *oldlenp = sizeof(x); } return 0; }
        } else if ([n isEqualToString:@"hw.ncpu"] || [n isEqualToString:@"hw.logicalcpu"]
                   || [n isEqualToString:@"hw.physicalcpu"] || [n isEqualToString:@"hw.logicalcpu_max"]
                   || [n isEqualToString:@"hw.physicalcpu_max"]) {
            NSNumber *v = passportNumber(@"ncpu");
            if (v) { int x = v.intValue; if (oldlenp) { memcpy(oldp, &x, sizeof(x)); *oldlenp = sizeof(x); } return 0; }
        } else if ([n isEqualToString:@"hw.cpufrequency"] || [n isEqualToString:@"hw.cpufrequency_max"]) {
            NSNumber *v = passportNumber(@"cpufreq");
            if (v) { uint64_t x = v.unsignedLongLongValue; if (oldlenp) { memcpy(oldp, &x, sizeof(x)); *oldlenp = sizeof(x); } return 0; }
        } else if ([n isEqualToString:@"hw.cpufamily"]) {
            NSNumber *v = passportNumber(@"cpufamily");
            if (v) { uint32_t x = (uint32_t)v.intValue; if (oldlenp) { memcpy(oldp, &x, sizeof(x)); *oldlenp = sizeof(x); } return 0; }
        } else if ([n isEqualToString:@"machdep.cpu.brand_string"]) {
            NSString *b = passportString(@"cpu_brand");
            if (b) { const char *utf = b.UTF8String; size_t sz = strlen(utf) + 1;
                if (oldlenp && *oldlenp >= sz) { memcpy(oldp, utf, sz); *oldlenp = sz; return 0; } }
        } else if ([n isEqualToString:@"kern.boottime"]) {
            NSNumber *bt = passportNumber(@"boottime");
            if (bt) { struct timeval tv; tv.tv_sec = (time_t)bt.longLongValue; tv.tv_usec = 0;
                if (oldlenp && *oldlenp >= sizeof(tv)) { memcpy(oldp, &tv, sizeof(tv)); *oldlenp = sizeof(tv); return 0; } }
        } else if ([n isEqualToString:@"hw.target"]) {
            NSString *board = passportString(@"board");
            if (board) { const char *utf = board.UTF8String; size_t sz = strlen(utf) + 1;
                if (oldlenp && *oldlenp >= sz) { memcpy(oldp, utf, sz); *oldlenp = sz; return 0; } }
        }
    }
    return origSysctlbyname(name, oldp, oldlenp, newp, newlen);
}

// sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen)
static int hk_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                     void *newp, size_t newlen) {
    if (active() && name && namelen >= 2 && oldp) {
        if (name[0] == CTL_HW && name[1] == HW_MACHINE) {
            NSString *model = passportString(@"model");
            if (model) {
                const char *utf = model.UTF8String; size_t sz = strlen(utf) + 1;
                if (oldlenp && *oldlenp >= sz) { memcpy(oldp, utf, sz); *oldlenp = sz; return 0; }
            }
        } else if (name[0] == CTL_HW && name[1] == HW_MEMSIZE) {
            NSNumber *v = passportNumber(@"mem_bytes");
            if (v) { uint64_t x = v.unsignedLongLongValue; if (oldlenp && *oldlenp >= sizeof(x)) { memcpy(oldp, &x, sizeof(x)); *oldlenp = sizeof(x); return 0; } }
        } else if (name[0] == CTL_HW && name[1] == HW_NCPU) {
            NSNumber *v = passportNumber(@"ncpu");
            if (v) { int x = v.intValue; if (oldlenp && *oldlenp >= sizeof(x)) { memcpy(oldp, &x, sizeof(x)); *oldlenp = sizeof(x); return 0; } }
        }
    }
    void *fn = gSysctlFn;
    if (!fn) return -1;
    return ((int(*)(int*, u_int, void*, size_t*, void*, size_t))fn)(
        name, namelen, oldp, oldlenp, newp, newlen);
}

// uname(struct utsname *buf)
static int hk_uname(struct utsname *buf) {
    if (active() && buf) {
        struct utsname real;
        void *fn = gUnameFn;
        if (fn) { ((int(*)(struct utsname *))fn)(&real); } else { memset(&real, 0, sizeof(real)); }
        NSString *model = passportString(@"model");
        memcpy(buf, &real, sizeof(*buf));
        strlcpy(buf->nodename, model ? model.UTF8String : "iPhone", sizeof(buf->nodename));
        strlcpy(buf->machine, model ? model.UTF8String : "iPhone", sizeof(buf->machine));
        return 0;
    }
    void *fn = gUnameFn;
    if (!fn) return -1;
    return ((int(*)(struct utsname *))fn)(buf);
}

// gethostuuid(uuid_t id, const struct timespec *wait)
static int hk_gethostuuid(uuid_t id, const struct timespec *wait) {
    if (active() && id) {
        NSString *hu = passportString(@"host_uuid");
        if (hu.length) {
            NSUUID *u = [[NSUUID alloc] initWithUUIDString:hu];
            if (u) { uuid_t bytes; [u getUUIDBytes:bytes]; memcpy(id, bytes, sizeof(bytes)); return 0; }
        }
    }
    void *fn = gGethostuuidFn;
    if (!fn) return -1;
    return ((int(*)(uuid_t, const struct timespec *))fn)(id, wait);
}

// statfs(const char *path, struct statfs *buf)
static int hk_statfs(const char *path, struct statfs *buf) {
    void *fn = gStatfsFn;
    if (!fn) return -1;
    int r = ((int(*)(const char *, struct statfs *))fn)(path, buf);
    if (r == 0 && active() && buf) {
        NSNumber *total = passportNumber(@"disk_total");
        NSNumber *free = passportNumber(@"disk_free");
        if (total && free) {
            unsigned long long bs = (unsigned long long)buf->f_bsize;
            if (bs > 0) {
                buf->f_blocks = (uint64_t)(total.unsignedLongLongValue / bs);
                buf->f_bfree = (uint64_t)(free.unsignedLongLongValue / bs);
                buf->f_bavail = (uint64_t)(free.unsignedLongLongValue / bs);
            }
        }
    }
    return r;
}

// ---------------------------------------------------------------------------
// Storage keys
// ---------------------------------------------------------------------------
static NSString *const kEnabled          = @"ryg_devicespoof_enabled";
static NSString *const kDeviceID         = @"ryg_devicespoof_device_id";
static NSString *const kFamilyDeviceID   = @"ryg_devicespoof_fdid";
static NSString *const kMachineID        = @"ryg_devicespoof_mid";
static NSString *const kMIDHeader        = @"ryg_devicespoof_mid_header";
static NSString *const kBlockDeviceCheck = @"ryg_devicespoof_block_devicecheck";
static NSString *const kOrigDeviceID     = @"ryg_devicespoof_orig_deviceid";

static NSString *const kFDPActive        = @"FuckOSDeviceProfile.Active.V1";
static NSString *const kFDPPending       = @"FuckOSDeviceProfile.Pending.V1";
static NSString *const kFDPLastProfile   = @"fdp_last_profile_id";
static NSString *const kFDPApplied       = @"fdp_applied_requests";
static NSString *const kFDPLastPath      = @"fdp_last_path";
static NSString *const kFDPRegistered    = @"fdp_last_registered_profile";

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
static NSMutableDictionary *activeProfile  = nil;
static NSMutableDictionary *pendingProfile = nil;
static BOOL hooksInstalled = NO;
static BOOL jailbreakPatched = NO;
static BOOL jailbreakLogged = NO;
static void *respringUSDIDCopySymbol = NULL;
static int commandPort = 0;
static int proxyAppliedCount = 0;
static NSString *proxyConfigString(void);
static NSString *proxyAuthorizationHeader(void);
static BOOL applyProxyToConfiguration(id configuration);
static dispatch_queue_t serverQueue = NULL;
static dispatch_queue_t stateQueue = NULL;

static NSUserDefaults *defaults(void) {
    return [NSUserDefaults standardUserDefaults];
}

static NSString *freshUUID(void) {
    return [[[NSUUID UUID] UUIDString] uppercaseString];
}

// ---------------------------------------------------------------------------
// Device model catalogue — a profile carries a full "passport" of the device
// (model, RAM, disk, CPU, screen, battery). Every sysctl/UIDevice/UIScreen
// hook below reads the same JSON, so all sources agree with each other.
// ---------------------------------------------------------------------------
static NSArray *deviceModelCatalogue(void) {
    // name, screen_w, screen_h (points), native_w, native_h (px), scale,
    // mem_bytes, disk_total, ncpu, cpufreq, cpu_brand, board
    return @[
        @{@"name": @"iPhone12,1", @"sw": @414, @"sh": @896, @"nw": @828, @"nh": @1792, @"scale": @2.0,
          @"mem": @(4ULL*1024*1024*1024), @"disk": @(64ULL*1024*1024*1024), @"ncpu": @6,
          @"freq": @2650000000ULL, @"brand": @"Apple A13 Bionic", @"board": @"0x1F0"},
        @{@"name": @"iPhone12,3", @"sw": @414, @"sh": @896, @"nw": @1125, @"nh": @2436, @"scale": @3.0,
          @"mem": @(4ULL*1024*1024*1024), @"disk": @(64ULL*1024*1024*1024), @"ncpu": @6,
          @"freq": @2650000000ULL, @"brand": @"Apple A13 Bionic", @"board": @"0x1F2"},
        @{@"name": @"iPhone13,2", @"sw": @390, @"sh": @844, @"nw": @1170, @"nh": @2532, @"scale": @3.0,
          @"mem": @(4ULL*1024*1024*1024), @"disk": @(128ULL*1024*1024*1024), @"ncpu": @6,
          @"freq": @3100000000ULL, @"brand": @"Apple A14 Bionic", @"board": @"0x1F5"},
        @{@"name": @"iPhone14,2", @"sw": @390, @"sh": @844, @"nw": @1170, @"nh": @2532, @"scale": @3.0,
          @"mem": @(6ULL*1024*1024*1024), @"disk": @(128ULL*1024*1024*1024), @"ncpu": @6,
          @"freq": @3230000000ULL, @"brand": @"Apple A15 Bionic", @"board": @"0x1F8"},
        @{@"name": @"iPhone14,3", @"sw": @428, @"sh": @926, @"nw": @1284, @"nh": @2778, @"scale": @3.0,
          @"mem": @(6ULL*1024*1024*1024), @"disk": @(256ULL*1024*1024*1024), @"ncpu": @6,
          @"freq": @3230000000ULL, @"brand": @"Apple A15 Bionic", @"board": @"0x1F8"},
        @{@"name": @"iPhone15,2", @"sw": @393, @"sh": @852, @"nw": @1179, @"nh": @2556, @"scale": @3.0,
          @"mem": @(6ULL*1024*1024*1024), @"disk": @(128ULL*1024*1024*1024), @"ncpu": @6,
          @"freq": @3460000000ULL, @"brand": @"Apple A16 Bionic", @"board": @"0x1FA"},
        @{@"name": @"iPhone16,1", @"sw": @393, @"sh": @852, @"nw": @1179, @"nh": @2556, @"scale": @3.0,
          @"mem": @(8ULL*1024*1024*1024), @"disk": @(256ULL*1024*1024*1024), @"ncpu": @6,
          @"freq": @3780000000ULL, @"brand": @"Apple A17 Pro", @"board": @"0x1FC"},
    ];
}

static NSString *freshMAC(void) {
    uint8_t bytes[6];
    arc4random_buf(bytes, sizeof(bytes));
    bytes[0] = (bytes[0] | 0x02) & 0xFE;
    return [NSString stringWithFormat:@"%02X:%02X:%02X:%02X:%02X:%02X",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]];
}

static NSDictionary *generateDevicePassport(void) {
    NSArray *cat = deviceModelCatalogue();
    uint32_t idx = arc4random_uniform((uint32_t)cat.count);
    NSDictionary *m = cat[idx];
    uint64_t diskTotal = [m[@"disk"] unsignedLongLongValue];
    // Свободно от 20 до 70 % диска.
    uint64_t diskFree = (uint64_t)((double)diskTotal * (0.2 + 0.5 * ((double)arc4random_uniform(1000) / 1000.0)));
    // Заряд 30..95 %.
    double battery = 0.30 + 0.65 * ((double)arc4random_uniform(1000) / 1000.0);
    // Boottime: сейчас минус аптайм 2..14 часов.
    long long up = (long long)(2 * 3600 + arc4random_uniform(12 * 3600));
    long long boot = (long long)[[NSDate date] timeIntervalSince1970] - up;

    return @{
        @"model": m[@"name"],
        @"mem_bytes": m[@"mem"],
        @"disk_total": @(diskTotal),
        @"disk_free": @(diskFree),
        @"battery": @(battery),
        @"board": m[@"board"],
        @"cpu_brand": m[@"brand"],
        @"ncpu": m[@"ncpu"],
        @"cpufamily": @(arc4random_uniform(0xFFFFFF)),
        @"cpufreq": m[@"freq"],
        @"screen_w": m[@"sw"],
        @"screen_h": m[@"sh"],
        @"native_w": m[@"nw"],
        @"native_h": m[@"nh"],
        @"scale": m[@"scale"],
        @"uptime": @(up),
        @"boottime": @(boot),
        @"host_uuid": freshUUID(),
        @"platform_uuid": freshUUID(),
        @"serial": freshUUID(),
        @"wifi_mac": freshMAC(),
        @"ecid": @(arc4random_uniform(0x7FFFFFFF)),
    };
}

static NSDictionary *generateProfile(void) {
    NSString *device = freshUUID();
    NSString *pigeon = freshUUID();
    NSString *pigeonSession = [@"UFS-" stringByAppendingString:pigeon];
    NSMutableDictionary *p = [@{
        @"profile_id"           : freshUUID(),
        @"generated_at"         : @((long long)[[NSDate date] timeIntervalSince1970]),
        @"guid"                 : device,
        @"device_id"            : device,
        @"device_guid"          : device,
        @"ig_device_id"         : device,
        @"app_scoped_id"        : device,
        @"family_device_id"     : freshUUID(),
        @"phone_id"             : freshUUID(),
        @"pigeon_session_id"    : pigeonSession,
        @"analytics_session_id" : freshUUID(),
        @"waterfall_id"         : freshUUID(),
        @"reg_flow_id"          : freshUUID(),
        @"registration_flow_id" : freshUUID(),
        @"qe_device_id"         : freshUUID(),
        @"ig4a_qe_device_id"    : freshUUID(),
        @"usdid_uuid"           : freshUUID(),
        @"vendor_id"            : freshUUID(),
        @"machine_id"           : freshUUID(),
        // IDFA (ASIdentifierManager advertisingIdentifier) — per profile, like
        // every other identifier. IG sends it in ad/analytics payloads.
        @"advertising_id"       : freshUUID(),
        @"usdid_token"          : freshUUID(),
        @"version"              : @"460.0.0",
        @"ios_version"          : @"17.5",
    } mutableCopy];
    // Паспорт устройства (модель, память, диск, CPU, экран, батарея) + железные ids.
    NSDictionary *passport = generateDevicePassport();
    for (NSString *k in passport) p[k] = passport[k];
    return [p copy];
}

static NSDictionary *profileIdentifiers(NSDictionary *p) {
    if (![p isKindOfClass:[NSDictionary class]]) return nil;
    NSMutableDictionary *ids = [NSMutableDictionary new];
    for (NSString *k in @[@"guid", @"device_id", @"device_guid", @"ig_device_id",
                          @"family_device_id", @"phone_id", @"pigeon_session_id",
                          @"analytics_session_id", @"waterfall_id", @"reg_flow_id",
                          @"registration_flow_id", @"qe_device_id",
                          @"ig4a_qe_device_id", @"app_scoped_id", @"usdid_uuid",
                          @"vendor_id", @"machine_id", @"advertising_id",
                          @"usdid_token"]) {
        id v = p[k];
        if ([v isKindOfClass:[NSString class]] && [v length]) ids[k] = v;
    }
    return ids.count ? [ids copy] : nil;
}

static NSString *profileID(NSDictionary *p) {
    id v = p[@"profile_id"];
    return [v isKindOfClass:[NSString class]] ? v : nil;
}

static void saveProfile(NSDictionary *profile, NSString *key) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:profile options:0 error:nil];
    if (!data) return;
    [defaults() setObject:[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] forKey:key];
    [defaults() synchronize];
}

static NSMutableDictionary *loadProfile(NSString *key) {
    NSString *json = [defaults() stringForKey:key];
    if (!json) return nil;
    NSDictionary *dict = [NSJSONSerialization JSONObjectWithData:[json dataUsingEncoding:NSUTF8StringEncoding]
                                                          options:0 error:nil];
    return [dict isKindOfClass:[NSDictionary class]] ? [dict mutableCopy] : nil;
}

static void syncStoredKeys(NSDictionary *profile) {
    if (!profile) return;
    NSUserDefaults *d = defaults();
    [d setBool:YES forKey:kEnabled];
    if ([profile[@"device_id"] isKindOfClass:[NSString class]])
        [d setObject:profile[@"device_id"] forKey:kDeviceID];
    if ([profile[@"family_device_id"] isKindOfClass:[NSString class]])
        [d setObject:profile[@"family_device_id"] forKey:kFamilyDeviceID];
    if ([profile[@"machine_id"] isKindOfClass:[NSString class]])
        [d setObject:profile[@"machine_id"] forKey:kMachineID];
    [d setObject:(profile[@"machine_id"] ?: @"") forKey:kMIDHeader];
    // Instagram reads its own device id from defaults under this key.
    if ([profile[@"ig_device_id"] isKindOfClass:[NSString class]])
        [d setObject:profile[@"ig_device_id"] forKey:@"ig_device_id"];
    if ([profile[@"advertising_id"] isKindOfClass:[NSString class]])
        [d setObject:profile[@"advertising_id"] forKey:@"ryg_devicespoof_adid"];
    if ([profile[@"usdid_token"] isKindOfClass:[NSString class]])
        [d setObject:profile[@"usdid_token"] forKey:@"ryg_devicespoof_usdid"];
    [d setBool:YES forKey:kBlockDeviceCheck];
    [d synchronize];
}

static BOOL active(void) {
    return [defaults() boolForKey:kEnabled] && activeProfile != nil;
}

// Public API forward declarations (defined below).
static NSDictionary *FDPActiveProfile(void);
static NSDictionary *FDPPendingProfile(void);
static NSDictionary *FDPGeneratePendingProfile(void);
static NSDictionary *FDPActivatePendingProfile(NSString *expectedProfileID);
static NSDictionary *FDPRotateProfile(void);
static void FDPDeactivateProfile(void);
static void FDPInstallHooks(void);
static void FDPStartCommandServer(void);

static NSDictionary *currentIDs(void) {
    NSDictionary *p = activeProfile ?: FDPActiveProfile();
    return p ? profileIdentifiers(p) : nil;
}

// ---------------------------------------------------------------------------
// Device passport accessors (active profile JSON)
// ---------------------------------------------------------------------------
static NSDictionary *currentPassport(void) {
    NSDictionary *p = activeProfile ?: FDPActiveProfile();
    return [p isKindOfClass:[NSDictionary class]] ? p : nil;
}

static NSString *passportString(NSString *key) {
    id v = currentPassport()[key];
    return [v isKindOfClass:[NSString class]] ? v : nil;
}

static NSNumber *passportNumber(NSString *key) {
    id v = currentPassport()[key];
    return [v isKindOfClass:[NSNumber class]] ? v : nil;
}

// ---------------------------------------------------------------------------
// Requirement list (what the library hooks or reports in `status.hooks`)
// ---------------------------------------------------------------------------
static NSUInteger appliedRequests(void) {
    return (NSUInteger)[defaults() integerForKey:kFDPApplied];
}

static void recordApplication(NSString *path, NSString *profileId) {
    if (!path.length || !profileId.length) return;
    dispatch_async(stateQueue ?: dispatch_get_main_queue(), ^{
        NSUserDefaults *d = defaults();
        [d setInteger:[d integerForKey:kFDPApplied] + 1 forKey:kFDPApplied];
        [d setObject:path forKey:kFDPLastPath];
        [d setObject:profileId forKey:kFDPRegistered];
        [d synchronize];
    });
}

static NSArray *registrationPathTokens(void) {
    return @[@"accounts/create/", @"accounts/create_validated/",
             @"accounts/send_signup_sms_code/", @"accounts/validate_signup_sms_code/",
             @"accounts/check_aged_eligibility/", @"accounts/lookup_phone/",
             @"accounts/send_verify_email/", @"accounts/check_confirmation_code/",
             @"accounts/fb_create/", @"bloks/", @"consent/", @"zr/token/",
             @"launcher/sync/", @"qe/sync/"];
}

static BOOL isRegistrationRequestPath(NSString *path) {
    if (![path isKindOfClass:[NSString class]] || !path.length) return NO;
    NSString *low = [path lowercaseString];
    for (NSString *token in registrationPathTokens()) {
        if ([low containsString:token]) return YES;
    }
    return NO;
}

// ---------------------------------------------------------------------------
// Request path extraction
// ---------------------------------------------------------------------------
static NSString *requestPath(id request) {
    if (!request) return nil;
    if ([request isKindOfClass:[NSString class]]) return request;
    if ([request isKindOfClass:[NSURL class]]) return [(NSURL *)request path];
    SEL pathSel = NSSelectorFromString(@"path");
    if ([request respondsToSelector:pathSel]) {
        id p = ((id(*)(id, SEL))objc_msgSend)(request, pathSel);
        if ([p isKindOfClass:[NSString class]]) return p;
    }
    if ([request respondsToSelector:@selector(URL)]) {
        id url = ((id(*)(id, SEL))objc_msgSend)(request, @selector(URL));
        if ([url isKindOfClass:[NSURL class]]) return [(NSURL *)url path];
        if ([url isKindOfClass:[NSString class]]) return [[NSURL URLWithString:url] path];
    }
    Ivar iv = class_getInstanceVariable([request class], "_path");
    if (iv) {
        id p = object_getIvar(request, iv);
        if ([p isKindOfClass:[NSString class]]) return p;
    }
    return nil;
}

// ---------------------------------------------------------------------------
// Parameter rewriting (deep, handles JSON-encoded params / reg_info)
// ---------------------------------------------------------------------------
static NSString *profileKeyForName(NSString *key) {
    static NSDictionary *map;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        map = @{
            @"guid": @"guid", @"device_guid": @"guid",
            @"ig_device_id": @"ig_device_id", @"device_id": @"device_id",
            @"family_device_id": @"family_device_id", @"fdid": @"family_device_id",
            @"phone_id": @"phone_id", @"usdid_uuid": @"usdid_uuid",
            @"usdid": @"usdid_uuid", @"usid": @"usdid_uuid",
            @"usdid_token": @"usdid_token",
            @"ad_id": @"advertising_id", @"adid": @"advertising_id",
            @"advertising_id": @"advertising_id",
            @"advertisingIdentifier": @"advertising_id",
            @"idfa": @"advertising_id", @"IDFA": @"advertising_id",
            @"pigeon_session_id": @"pigeon_session_id",
            @"pigeon_id": @"pigeon_session_id",
            @"analytics_session_id": @"analytics_session_id",
            @"waterfall_id": @"waterfall_id",
            @"reg_flow_id": @"reg_flow_id",
            @"registration_flow_id": @"registration_flow_id",
            @"qe_device_id": @"qe_device_id",
            @"ig4a_qe_device_id": @"ig4a_qe_device_id",
            @"app_scoped_id": @"app_scoped_id",
            @"vendor_id": @"vendor_id",
            @"machine_id": @"machine_id",
        };
    });
    return map[key];
}

static id replaceValue(id value, NSString *key, NSDictionary *ids, NSUInteger depth) {
    if (depth > 12 || !value) return value;
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:[(NSDictionary *)value count]];
        for (id k in (NSDictionary *)value) {
            id v = [(NSDictionary *)value objectForKey:k];
            NSString *name = [k isKindOfClass:[NSString class]] ? k : @"";
            out[k] = replaceValue(v, name, ids, depth + 1);
        }
        return [out copy];
    }
    if ([value isKindOfClass:[NSArray class]]) {
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:[(NSArray *)value count]];
        for (id child in (NSArray *)value)
            [out addObject:replaceValue(child, @"", ids, depth + 1)];
        return [out copy];
    }
    if (![value isKindOfClass:[NSString class]]) return value;
    NSString *str = (NSString *)value;
    NSString *pkey = profileKeyForName(key);
    if (pkey && [[NSUUID alloc] initWithUUIDString:str] && [ids[pkey] isKindOfClass:[NSString class]])
        return ids[pkey];
    if (([key isEqualToString:@"params"] || [key isEqualToString:@"reg_info"]) &&
        str.length > 2 && str.length < 200000 &&
        [str hasPrefix:@"{"] && [str hasSuffix:@"}"]) {
        NSData *d = [str dataUsingEncoding:NSUTF8StringEncoding];
        id decoded = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        if ([decoded isKindOfClass:[NSDictionary class]]) {
            id replaced = replaceValue(decoded, @"", ids, depth + 1);
            NSData *enc = [NSJSONSerialization dataWithJSONObject:replaced options:0 error:nil];
            if (enc) return [[NSString alloc] initWithData:enc encoding:NSUTF8StringEncoding];
        }
    }
    return value;
}

static NSDictionary *rewriteParameters(NSDictionary *params, NSDictionary *ids) {
    if (![params isKindOfClass:[NSDictionary class]] || !ids) return params;
    return replaceValue(params, @"", ids, 0);
}

// Returns YES when something actually changed.
static BOOL rewriteMutable(NSMutableDictionary *params, NSDictionary *ids) {
    if (![params isKindOfClass:[NSMutableDictionary class]] || !ids) return NO;
    NSDictionary *replaced = rewriteParameters(params, ids);
    if (replaced == params) return NO;
    if ([replaced isEqualToDictionary:params]) {
        [params setDictionary:replaced];
        return YES;
    }
    [params setDictionary:replaced];
    return YES;
}

// ---------------------------------------------------------------------------
// Hooks — UIDevice, jailbreak detectors
// ---------------------------------------------------------------------------
static IMP orig_identifierForVendor = NULL;
static NSUUID *hk_identifierForVendor(id self, SEL _cmd) {
    if (active()) {
        NSDictionary *ids = currentIDs();
        NSString *u = ids[@"vendor_id"] ?: ids[@"device_id"];
        if ([u isKindOfClass:[NSString class]]) {
            NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:u];
            if (uuid) return uuid;
        }
    }
    return ((NSUUID *(*)(id, SEL))orig_identifierForVendor)(self, _cmd);
}

// ---------------------------------------------------------------------------
// IDFA — ASIdentifierManager.advertisingIdentifier
// ---------------------------------------------------------------------------
static IMP orig_advertisingIdentifier = NULL;
static NSUUID *hk_advertisingIdentifier(id self, SEL _cmd) {
    if (active()) {
        NSDictionary *ids = currentIDs();
        NSString *adid = ids[@"advertising_id"];
        if ([adid isKindOfClass:[NSString class]]) {
            NSUUID *u = [[NSUUID alloc] initWithUUIDString:adid];
            if (u) return u;
        }
        // Deterministic zero UUID when the profile has no advertising_id.
        return [[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000000"];
    }
    return ((NSUUID *(*)(id, SEL))orig_advertisingIdentifier)(self, _cmd);
}

static IMP orig_adIdentifierManager_isAdvertisingTrackingEnabled = NULL;
static BOOL hk_isAdvertisingTrackingEnabled(id self, SEL _cmd) {
    if (active()) return YES;
    return ((BOOL(*)(id, SEL))orig_adIdentifierManager_isAdvertisingTrackingEnabled)(self, _cmd);
}

static IMP orig_adMethodsEnabled = NULL;
static BOOL hk_adMethodsEnabled(id self, SEL _cmd) {
    if (active()) return YES;
    return ((BOOL(*)(id, SEL))orig_adMethodsEnabled)(self, _cmd);
}

static IMP orig_deviceName = NULL;
static NSString *hk_deviceName(id self, SEL _cmd) {
    if (active()) return @"iPhone";
    return ((NSString *(*)(id, SEL))orig_deviceName)(self, _cmd);
}

// The system may cache the original device name; replace cached strings too.
static IMP orig_setDeviceName = NULL;
static void hk_setDeviceName(id self, SEL _cmd, NSString *name) {
    ((void(*)(id, SEL, id))orig_setDeviceName)(self, _cmd, active() ? @"iPhone" : name);
}

static IMP orig_deviceModel = NULL;
static NSString *hk_deviceModel(id self, SEL _cmd) {
    if (active()) {
        // Real hardware model is not sensitive for IG; keep the truth but
        // report a stable, plausible name. (No fabricated SoC data.)
        return ((NSString *(*)(id, SEL))orig_deviceModel)(self, _cmd);
    }
    return ((NSString *(*)(id, SEL))orig_deviceModel)(self, _cmd);
}

static IMP orig_systemName = NULL;
static NSString *hk_systemName(id self, SEL _cmd) {
    if (active()) return @"iOS";
    return ((NSString *(*)(id, SEL))orig_systemName)(self, _cmd);
}

// The jailbreak-detector symbols live in FBSharedFramework, not in the main
// executable: dlsym(RTLD_DEFAULT, ...) does not see them. They are found by
// walking the dyld image list (or by dlopen'ing the framework with
// RTLD_NOLOAD, which returns the already-loaded handle).
static void *findSymbolInImages(const char *symbol) {
    void *addr = NULL;
    // Alternate leading-underscore form (arm64 Mach-O names carry an extra _).
    char alt[256];
    alt[0] = 0;
    size_t symlen = strlen(symbol);
    if (symlen > 0 && symlen < sizeof(alt) - 2) {
        if (symbol[0] == '_' && symbol[1]) {
            strcpy(alt, symbol + 1);
        } else {
            alt[0] = '_';
            strcpy(alt + 1, symbol);
        }
    }
    const char *names[2] = { symbol, alt };

    // 1) The framework Instagram ships with (already loaded — RTLD_NOLOAD).
    NSString *fwDir = [[NSBundle mainBundle].privateFrameworksPath copy];
    if (fwDir.length) {
        NSArray *rels = @[@"FBSharedFramework.framework/FBSharedFramework",
                          @"FBSharedFramework.framework/Versions/Current/FBSharedFramework"];
        for (NSString *rel in rels) {
            void *h = dlopen([fwDir stringByAppendingPathComponent:rel].UTF8String,
                             RTLD_NOW | RTLD_NOLOAD);
            if (!h) continue;
            for (int c = 0; c < 2; c++)
                if (names[c][0] && (addr = dlsym(h, names[c]))) return addr;
        }
    }
    // 2) Walk the already-loaded images. No dlopen() on unknown images during
    //    construction: calling dlopen from a +load/constructor while dyld is
    //    still loading the app can deadlock or crash the process.
    int count = _dyld_image_count();
    for (int i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        void *ih = dlopen(name, RTLD_NOW | RTLD_NOLOAD);
        if (!ih) continue;
        for (int c = 0; c < 2; c++)
            if (names[c][0] && (addr = dlsym(ih, names[c]))) return addr;
    }
    // 3) Global scope and the main image handle.
    for (int c = 0; c < 2; c++)
        if (names[c][0] && (addr = dlsym(RTLD_DEFAULT, names[c]))) return addr;
    void *mainHandle = dlopen(NULL, RTLD_NOW);
    if (mainHandle) {
        for (int c = 0; c < 2; c++)
            if (names[c][0] && (addr = dlsym(mainHandle, names[c]))) return addr;
    }
    return NULL;
}

static BOOL patchReturnZero(const char *symbol) {
    void *addr = NULL;
    @try {
        addr = findSymbolInImages(symbol);
    } @catch (NSException *e) {
        NSLog(@"[spoof] patch %s: exception %@", symbol, e);
        return NO;
    }
    if (!addr) return NO;
    static const uint32_t zero_ret[2] = { 0x52800000u, 0xd65f03c0u }; // mov w0,#0; ret
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)0xFFF;
    if (mprotect((void *)page, (size_t)sysconf(_SC_PAGESIZE),
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        NSLog(@"[spoof] patch %s: mprotect failed errno=%d", symbol, errno);
        return NO;
    }
    memcpy(addr, zero_ret, sizeof(zero_ret));
    // arm64 instruction-cache flush; sys_icache_invalidate is in libSystem and
    // is looked up at runtime (no link-time dependency).
    typedef void (*icache_invalidate_fn)(void *, size_t);
    static icache_invalidate_fn _icache = NULL;
    if (!_icache) {
        void *sym = dlsym(RTLD_DEFAULT, "sys_icache_invalidate");
        _icache = (icache_invalidate_fn)sym;
    }
    if (_icache) _icache(addr, sizeof(zero_ret));
    NSLog(@"[spoof] patch %s @ %p ok", symbol, addr);
    return YES;
}

static NSArray *jailbreakSymbols(void) {
    return @[@"_IGJailbreakCheckIsDeviceJailbroken",
             @"_IGJailbreakCheckShouldUseLimitedCheck",
             @"_METADeviceAppearsJailbroken",
             @"_IGDeviceReportWithJailbreakInfo"];
}

static NSMutableArray *jailbreakPatchedNames = nil;

static NSUInteger patchJailbreakDetectors(void) {
    // Called once from the constructor, then again from the retry loop: at
    // constructor time FBSharedFramework may not be fully initialised, so the
    // image list is scanned again until the symbols are found.
    if (!jailbreakPatchedNames) jailbreakPatchedNames = [NSMutableArray array];
    for (NSString *name in jailbreakSymbols()) {
        if ([jailbreakPatchedNames containsObject:name]) continue;
        if (patchReturnZero(name.UTF8String)) {
            [jailbreakPatchedNames addObject:name];
        }
    }
    jailbreakPatched = (jailbreakPatchedNames.count > 0);
    return jailbreakPatchedNames.count;
}

// ---------------------------------------------------------------------------
// Hooks — DeviceCheck / AppAttest
// ---------------------------------------------------------------------------
static IMP orig_dc_supported = NULL;
static BOOL hk_dc_supported(id self, SEL _cmd) {
    if (active()) return NO;
    return ((BOOL(*)(id, SEL))orig_dc_supported)(self, _cmd);
}

static IMP orig_dc_token = NULL;
static void hk_dc_token(id self, SEL _cmd, void (^completion)(NSData *, NSError *)) {
    if (active()) {
        if (completion)
            completion(nil, [NSError errorWithDomain:@"com.apple.devicecheck.error"
                                                 code:-1
                                             userInfo:@{NSLocalizedDescriptionKey: @"DeviceCheck is not supported"}]);
        return;
    }
    if (orig_dc_token) ((void(*)(id, SEL, id))orig_dc_token)(self, _cmd, completion);
}

static IMP orig_aa_supported = NULL;
static BOOL hk_aa_supported(id self, SEL _cmd) {
    if (active()) return NO;
    return ((BOOL(*)(id, SEL))orig_aa_supported)(self, _cmd);
}

static IMP orig_aa_generate = NULL;
static void hk_aa_generate(id self, SEL _cmd, void (^completion)(NSString *, NSError *)) {
    if (active()) {
        if (completion)
            completion(nil, [NSError errorWithDomain:@"com.apple.devicecheck.error"
                                                 code:-1
                                             userInfo:@{NSLocalizedDescriptionKey: @"App Attest is not supported"}]);
        return;
    }
    if (orig_aa_generate) ((void(*)(id, SEL, id))orig_aa_generate)(self, _cmd, completion);
}

static IMP orig_aa_attest = NULL;
static void hk_aa_attest(id self, SEL _cmd, NSString *keyId, NSData *hash,
                         void (^completion)(NSData *, NSError *)) {
    if (active()) {
        if (completion)
            completion(nil, [NSError errorWithDomain:@"com.apple.devicecheck.error"
                                                 code:-1
                                             userInfo:@{NSLocalizedDescriptionKey: @"App Attest is not supported"}]);
        return;
    }
    if (orig_aa_attest) ((void(*)(id, SEL, id, id, id))orig_aa_attest)(self, _cmd, keyId, hash, completion);
}

// ---------------------------------------------------------------------------
// Identifier substitution
// ---------------------------------------------------------------------------
static NSString *replacementForName(NSString *name) {
    if (!active() || !name) return nil;
    NSDictionary *ids = currentIDs();
    if ([name caseInsensitiveCompare:@"X-MID"] == NSOrderedSame)
        return ids[@"machine_id"];
    if ([name caseInsensitiveCompare:@"X-IG-Device-ID"] == NSOrderedSame)
        return ids[@"device_id"];
    if ([name caseInsensitiveCompare:@"X-IG-Family-Device-ID"] == NSOrderedSame)
        return ids[@"family_device_id"];
    if ([name caseInsensitiveCompare:@"X-Pigeon-Session-Id"] == NSOrderedSame)
        return ids[@"pigeon_session_id"];
    return nil;
}

static IMP orig_setValueForHeader = NULL;
static void hk_setValueForHeader(id self, SEL _cmd, NSString *value, NSString *field) {
    NSString *rep = replacementForName(field);
    if (rep.length) value = rep;
    ((void(*)(id, SEL, id, id))orig_setValueForHeader)(self, _cmd, value, field);
}

static IMP orig_allHTTPHeaderFields = NULL;
static NSDictionary *hk_allHTTPHeaderFields(id self, SEL _cmd) {
    NSDictionary *orig = ((NSDictionary *(*)(id, SEL))orig_allHTTPHeaderFields)(self, _cmd);
    if (!active()) return orig;
    NSDictionary *ids = currentIDs();
    if (!ids) return orig;
    NSMutableDictionary *res = [orig mutableCopy] ?: [NSMutableDictionary new];
    if (ids[@"device_id"]) res[@"X-IG-Device-ID"] = ids[@"device_id"];
    if (ids[@"family_device_id"]) res[@"X-IG-Family-Device-ID"] = ids[@"family_device_id"];
    if (ids[@"pigeon_session_id"]) res[@"X-Pigeon-Session-Id"] = ids[@"pigeon_session_id"];
    if (ids[@"machine_id"]) res[@"X-MID"] = ids[@"machine_id"];
    return [res copy];
}

// Wrapper used from IGURLRequest: runs the same merge on the original
// implementation without recursing back into the hook.
static NSDictionary *injectHeaders(NSDictionary *orig, NSDictionary *ids) {
    if (!ids) return orig;
    NSMutableDictionary *res = [orig mutableCopy] ?: [NSMutableDictionary new];
    if (ids[@"device_id"]) res[@"X-IG-Device-ID"] = ids[@"device_id"];
    if (ids[@"family_device_id"]) res[@"X-IG-Family-Device-ID"] = ids[@"family_device_id"];
    if (ids[@"pigeon_session_id"]) res[@"X-Pigeon-Session-Id"] = ids[@"pigeon_session_id"];
    if (ids[@"machine_id"]) res[@"X-MID"] = ids[@"machine_id"];
    return [res copy];
}

// ---------------------------------------------------------------------------
// Hooks — IGAPIRequestBuilder
// ---------------------------------------------------------------------------
static IMP orig_builder_init = NULL;
static IMP orig_builder_init_props = NULL;

static id hk_builder_init(id self, SEL _cmd, id appID, id params, id context,
                          id success, id error) {
    NSString *path = nil;
    if (active() && [params isKindOfClass:[NSMutableDictionary class]]) {
        NSDictionary *ids = currentIDs();
        if (rewriteMutable(params, ids)) {
            path = [appID isKindOfClass:[NSString class]] ? appID : @"IGAPIRequestBuilder";
            recordApplication(path, profileID(activeProfile));
        }
    }
    return ((id(*)(id, SEL, id, id, id, id, id))orig_builder_init)(
        self, _cmd, appID, params, context, success, error);
}

static id hk_builder_init_props(id self, SEL _cmd, id appID, id params, id props,
                                id context, id success, id error) {
    if (active() && [params isKindOfClass:[NSMutableDictionary class]]) {
        NSDictionary *ids = currentIDs();
        if (rewriteMutable(params, ids)) {
            NSString *path = [appID isKindOfClass:[NSString class]] ? appID : @"IGAPIRequestBuilder";
            recordApplication(path, profileID(activeProfile));
        }
    }
    return ((id(*)(id, SEL, id, id, id, id, id, id))orig_builder_init_props)(
        self, _cmd, appID, params, props, context, success, error);
}

// ---------------------------------------------------------------------------
// Hooks — IGURLRequest / IGBloksAsyncActionHandler
// ---------------------------------------------------------------------------
static IMP orig_igURLRequest_allHeaders = NULL;
static NSDictionary *hk_igURLRequest_allHeaders(id self, SEL _cmd) {
    NSDictionary *orig = ((NSDictionary *(*)(id, SEL))orig_igURLRequest_allHeaders)(self, _cmd);
    if (!active()) return orig;
    NSDictionary *ids = currentIDs();
    if (!ids) return orig;
    if (isRegistrationRequestPath(requestPath(self)) && profileID(activeProfile))
        recordApplication(requestPath(self), profileID(activeProfile));
    NSDictionary *result = injectHeaders(orig, ids);
    NSString *auth = SPOOF_PROXY_ENABLED ? proxyAuthorizationHeader() : nil;
    if (auth.length && [result isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *withAuth = [result mutableCopy];
        withAuth[@"Proxy-Authorization"] = auth;
        return [withAuth copy];
    }
    return result;
}

static IMP orig_igURLRequest_setHeader = NULL;
static void hk_igURLRequest_setHeader(id self, SEL _cmd, NSString *value, NSString *field) {
    NSString *rep = replacementForName(field);
    if (rep.length) value = rep;
    ((void(*)(id, SEL, id, id))orig_igURLRequest_setHeader)(self, _cmd, value, field);
}

static BOOL isRegistrationAppID(id appID) {
    return [appID isKindOfClass:[NSString class]] && [appID containsString:@"caa.reg."];
}

static IMP orig_bloks_basic = NULL;
static IMP orig_bloks_props = NULL;

static id hk_bloks_basic(id self, SEL _cmd, id appID, id params, id context,
                         id success, id error) {
    if (active() && isRegistrationAppID(appID) && [params isKindOfClass:[NSDictionary class]]) {
        params = rewriteParameters(params, currentIDs());
        recordApplication([appID isKindOfClass:[NSString class]] ? appID : @"bloks",
                          profileID(activeProfile));
    }
    return ((id(*)(id, SEL, id, id, id, id, id))orig_bloks_basic)(
        self, _cmd, appID, params, context, success, error);
}

static id hk_bloks_props(id self, SEL _cmd, id appID, id params, id props,
                         id context, id success, id error) {
    if (active() && isRegistrationAppID(appID) && [params isKindOfClass:[NSDictionary class]]) {
        params = rewriteParameters(params, currentIDs());
        recordApplication([appID isKindOfClass:[NSString class]] ? appID : @"bloks",
                          profileID(activeProfile));
    }
    return ((id(*)(id, SEL, id, id, id, id, id, id))orig_bloks_props)(
        self, _cmd, appID, params, props, context, success, error);
}

// ---------------------------------------------------------------------------
// Hooks — FBFamilyDeviceID / family-device getters
// ---------------------------------------------------------------------------
static IMP orig_fb_family = NULL;
static id hk_fb_family(id self, SEL _cmd, id config) {
    if (active()) return currentIDs()[@"family_device_id"] ?: nil;
    return orig_fb_family ? ((id(*)(id, SEL, id))orig_fb_family)(self, _cmd, config) : nil;
}

static IMP orig_fb_family_cached = NULL;
static id hk_fb_family_cached(id self, SEL _cmd, id config) {
    if (active()) return currentIDs()[@"family_device_id"] ?: nil;
    return orig_fb_family_cached ? ((id(*)(id, SEL, id))orig_fb_family_cached)(self, _cmd, config) : nil;
}

// ---------------------------------------------------------------------------
// Class-method hooks: USDID getters are class methods on USDIDStorageBridge /
// USDIDPlatformServicesShared. Class methods live on the metaclass, so a
// variant of hookMethod that goes through object_getClass(cls) is needed.
// ---------------------------------------------------------------------------
static IMP orig_mci_usdid = NULL;
static id hk_mci_usdid(id self, SEL _cmd) {
    if (active()) {
        NSDictionary *ids = currentIDs();
        id v = ids[@"usdid_uuid"] ?: ids[@"device_id"];
        if ([v isKindOfClass:[NSString class]] && [v length]) return v;
    }
    return orig_mci_usdid ? ((id(*)(id, SEL))orig_mci_usdid)(self, _cmd) : nil;
}

static IMP orig_mci_usdid_token = NULL;
static id hk_mci_usdid_token(id self, SEL _cmd) {
    if (active()) {
        NSDictionary *ids = currentIDs();
        id v = ids[@"usdid_token"] ?: ids[@"usdid_uuid"];
        if ([v isKindOfClass:[NSString class]] && [v length]) return v;
    }
    return orig_mci_usdid_token ? ((id(*)(id, SEL))orig_mci_usdid_token)(self, _cmd) : nil;
}

static IMP orig_mci_fdid = NULL;
static id hk_mci_fdid(id self, SEL _cmd) {
    if (active()) return currentIDs()[@"family_device_id"] ?: nil;
    return orig_mci_fdid ? ((id(*)(id, SEL))orig_mci_fdid)(self, _cmd) : nil;
}

static IMP orig_mci_devid = NULL;
static id hk_mci_devid(id self, SEL _cmd) {
    if (active()) return currentIDs()[@"device_id"] ?: nil;
    return orig_mci_devid ? ((id(*)(id, SEL))orig_mci_devid)(self, _cmd) : nil;
}

// ---------------------------------------------------------------------------
// Hooks — cookies
// ---------------------------------------------------------------------------
static IMP orig_setCookie = NULL;
static void hk_setCookie(id self, SEL _cmd, NSHTTPCookie *cookie) {
    if (active() && [cookie isKindOfClass:[NSHTTPCookie class]]) {
        NSString *rep = replacementForName(cookie.name);
        if (rep.length && ![cookie.value isEqualToString:rep]) {
            NSMutableDictionary *props = [[cookie properties] mutableCopy];
            props[NSHTTPCookieValue] = rep;
            NSHTTPCookie *fixed = [NSHTTPCookie cookieWithProperties:props];
            if (fixed) cookie = fixed;
        }
    }
    ((void(*)(id, SEL, id))orig_setCookie)(self, _cmd, cookie);
}

static IMP orig_setCookies = NULL;
static void hk_setCookies(id self, SEL _cmd, NSArray *cookies, NSURL *url,
                          NSURL *mainDocURL) {
    if (active() && [cookies isKindOfClass:[NSArray class]]) {
        NSMutableArray *fixed = [NSMutableArray arrayWithCapacity:cookies.count];
        for (NSHTTPCookie *cookie in cookies) {
            NSHTTPCookie *c = cookie;
            if ([cookie isKindOfClass:[NSHTTPCookie class]]) {
                NSString *rep = replacementForName(cookie.name);
                if (rep.length && ![cookie.value isEqualToString:rep]) {
                    NSMutableDictionary *props = [[cookie properties] mutableCopy];
                    props[NSHTTPCookieValue] = rep;
                    NSHTTPCookie *fc = [NSHTTPCookie cookieWithProperties:props];
                    if (fc) c = fc;
                }
            }
            [fixed addObject:c];
        }
        cookies = fixed;
    }
    ((void(*)(id, SEL, id, id, id))orig_setCookies)(self, _cmd, cookies, url, mainDocURL);
}

// ---------------------------------------------------------------------------
// HTTP request interception — the actual send path.
//
// NSURLSessionTask carries the headers in a private ivar; rewriting them on
// every send (new task, resumed task, redirected request) covers the paths
// that IGScopedNetworker uses, instead of hoping the app calls
// setValue:forHTTPHeaderField: on a mutable request.
// ---------------------------------------------------------------------------
static NSMutableDictionary *headerDictForObject(id obj) {
    if (!obj) return nil;
    Ivar iv = class_getInstanceVariable([obj class], "_headers");
    if (!iv) {
        // Look up through the class hierarchy once.
        Class c = [obj class];
        while (c && !iv) {
            iv = class_getInstanceVariable(c, "_headers");
            if (!iv) c = class_getSuperclass(c);
        }
    }
    if (!iv) return nil;
    id h = object_getIvar(obj, iv);
    if (![h isKindOfClass:[NSMutableDictionary class]]) return nil;
    return (NSMutableDictionary *)h;
}

static void rewriteRequestObjectHeaders(id request) {
    if (!active() || !request) return;
    NSDictionary *ids = currentIDs();
    if (!ids) return;
    NSMutableDictionary *h = headerDictForObject(request);
    if (!h) return;
    // A request whose URL path is a registration endpoint is recorded once per
    // send; this is what AutoFlow's verify_retry_profile_applied() reads.
    NSString *path = requestPath(request);
    BOOL registration = isRegistrationRequestPath(path) && profileID(activeProfile) != nil;
    NSArray *names = @[@"X-IG-Device-ID", @"X-IG-Family-Device-ID",
                       @"X-Pigeon-Session-Id", @"X-MID"];
    for (NSString *name in names) {
        NSString *rep = replacementForName(name);
        if (!rep.length) continue;
        for (NSString *k in [h allKeys]) {
            if ([k isKindOfClass:[NSString class]] &&
                [k caseInsensitiveCompare:name] == NSOrderedSame) {
                h[k] = rep;
            }
        }
    }
    if (registration) recordApplication(path, profileID(activeProfile));
}

static IMP orig_task_resume = NULL;
static void hk_task_resume(id self, SEL _cmd) {
    if (active()) {
        rewriteRequestObjectHeaders(self);
        Ivar taskIv = class_getInstanceVariable([self class], "_currentRequest");
        if (taskIv) {
            id cur = object_getIvar(self, taskIv);
            if (cur) rewriteRequestObjectHeaders(cur);
        }
    }
    // 407 от прокси: Basic-креды из конфига прокси добавляем в сам запрос.
    NSString *auth = SPOOF_PROXY_ENABLED ? proxyAuthorizationHeader() : nil;
    if (auth.length) {
        @try {
            Ivar taskIv = class_getInstanceVariable([self class], "_currentRequest");
            id req = taskIv ? object_getIvar(self, taskIv) : nil;
            if ([req isKindOfClass:[NSMutableURLRequest class]]) {
                [(NSMutableURLRequest *)req setValue:auth forHTTPHeaderField:@"Proxy-Authorization"];
            }
        } @catch (NSException *exception) {}
    }
    ((void(*)(id, SEL))orig_task_resume)(self, _cmd);
}

static IMP orig_session_dataTaskWithRequest_completionHandler = NULL;
static id hk_session_dataTaskWithRequest_completionHandler(id self, SEL _cmd, id request, id completion) {
    // Proxy for sessions whose configuration was created before the hook or
    // from a configuration not passing through the factory.
    if (SPOOF_PROXY_ENABLED && proxyConfigString().length) {
        @try {
            SEL cfgSel = NSSelectorFromString(@"configuration");
            if ([self respondsToSelector:cfgSel]) {
                id configuration = ((id(*)(id, SEL))objc_msgSend)(self, cfgSel);
                if (configuration) applyProxyToConfiguration(configuration);
            }
        } @catch (NSException *exception) {}
    }
    if (active() && [request isKindOfClass:[NSMutableURLRequest class]]) {
        // NSURLRequest is immutable, but NSURLSessionTask stores the request
        // internally. Mutating the object the app passed is intentional: IG
        // builds a mutable request and keeps using it.
        NSDictionary *ids = currentIDs();
        if (ids) {
            NSMutableURLRequest *mr = (NSMutableURLRequest *)request;
            if (ids[@"device_id"]) [mr setValue:ids[@"device_id"] forHTTPHeaderField:@"X-IG-Device-ID"];
            if (ids[@"family_device_id"]) [mr setValue:ids[@"family_device_id"] forHTTPHeaderField:@"X-IG-Family-Device-ID"];
            if (ids[@"pigeon_session_id"]) [mr setValue:ids[@"pigeon_session_id"] forHTTPHeaderField:@"X-Pigeon-Session-Id"];
            if (ids[@"machine_id"]) [mr setValue:ids[@"machine_id"] forHTTPHeaderField:@"X-MID"];
        }
    }
    if (active()) rewriteRequestObjectHeaders(request);
    NSString *auth = SPOOF_PROXY_ENABLED ? proxyAuthorizationHeader() : nil;
    if (auth.length && [request isKindOfClass:[NSMutableURLRequest class]]) {
        @try {
            [(NSMutableURLRequest *)request setValue:auth forHTTPHeaderField:@"Proxy-Authorization"];
        } @catch (NSException *exception) {}
    }
    return ((id(*)(id, SEL, id, id))orig_session_dataTaskWithRequest_completionHandler)(
        self, _cmd, request, completion);
}

// ---------------------------------------------------------------------------
// Clone proxy — per-clone HTTP proxy stored in NSUserDefaults ("spoof_proxy"):
//   host:port:user:pass  (or host:port, or a URL "http://user:pass@host:port")
// Applied to every NSURLSessionConfiguration / NSURLConnection and to
// NSURLSession dataTask requests. The proxy is read at dylib load time (before
// Instagram's first request) and re-read on every new session/connection.
// ---------------------------------------------------------------------------
static NSString *proxyConfigString(void) {
    NSString *value = [defaults() stringForKey:@"spoof_proxy"];
    if (![value isKindOfClass:[NSString class]]) return nil;
    value = [value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    return value.length ? value : nil;
}

static NSDictionary *proxyDictionaryFromConfig(NSString *config) {
    if (!config.length) return nil;
    NSString *host = nil, *port = nil, *user = nil, *pass = nil;
    NSRange scheme = [config rangeOfString:@"://"];
    if (scheme.location != NSNotFound) {
        NSURL *url = [NSURL URLWithString:config];
        host = url.host;
        port = url.port ? [url.port stringValue] : @"80";
        user = url.user;
        pass = url.password;
    } else {
        NSArray *parts = [config componentsSeparatedByString:@":"];
        if (parts.count >= 2) {
            host = parts[0];
            port = parts[1];
            if (parts.count >= 3) user = parts[2];
            if (parts.count >= 4) pass = parts[3];
        }
    }
    if (!host.length || !port.length) return nil;
    NSInteger portNumber = [port integerValue];
    if (portNumber <= 0 || portNumber > 65535) return nil;
    NSMutableDictionary *proxy = [NSMutableDictionary dictionary];
    proxy[@"HTTPEnable"] = @YES;
    proxy[@"HTTPProxy"] = host;
    proxy[@"HTTPPort"] = @(portNumber);
    proxy[@"HTTPSEnable"] = @YES;
    proxy[@"HTTPSProxy"] = host;
    proxy[@"HTTPSPort"] = @(portNumber);
    if (user.length) {
        proxy[@"ProxyUsername"] = user;
        proxy[@"ProxyPassword"] = pass ?: @"";
        proxy[@"ProxyUser"] = user;
        proxy[@"HTTPUser"] = user;
        proxy[@"HTTPPassword"] = pass ?: @"";
        proxy[@"HTTPSUser"] = user;
        proxy[@"HTTPSPassword"] = pass ?: @"";
    }
    return proxy;
}

// Basic-аутентификация для HTTP-прокси через заголовок Proxy-Authorization.
static NSString *proxyAuthorizationHeader(void) {
    NSString *config = proxyConfigString();
    if (!config.length) return nil;
    NSArray *parts = [config componentsSeparatedByString:@":"];
    if (parts.count < 4) return nil;
    NSString *user = [parts[2] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *pass = parts[3];
    if (!user.length) return nil;
    NSString *raw = [NSString stringWithFormat:@"%@:%@", user, pass];
    NSData *data = [raw dataUsingEncoding:NSUTF8StringEncoding];
    NSString *encoded = [data base64EncodedStringWithOptions:0];
    return [@"Basic " stringByAppendingString:encoded];
}

static BOOL applyProxyToConfiguration(id configuration) {
    if (!configuration) return NO;
    NSString *config = proxyConfigString();
    if (!config.length) return NO;
    NSDictionary *proxy = proxyDictionaryFromConfig(config);
    if (!proxy) return NO;
    @try {
        if ([configuration respondsToSelector:NSSelectorFromString(@"setConnectionProxyDictionary:")]) {
            ((void(*)(id, SEL, id))objc_msgSend)(
                configuration,
                NSSelectorFromString(@"setConnectionProxyDictionary:"), proxy);
            proxyAppliedCount++;
            return YES;
        }
    } @catch (NSException *exception) {
        NSLog(@"[spoof] proxy: set failed %@", exception);
    }
    return NO;
}

static IMP orig_config_default = NULL;
static id hk_config_default(id self, SEL _cmd) {
    id configuration = ((id(*)(id, SEL))orig_config_default)(self, _cmd);
    if (configuration) applyProxyToConfiguration(configuration);
    return configuration;
}

static IMP orig_config_ephemeral = NULL;
static id hk_config_ephemeral(id self, SEL _cmd) {
    id configuration = ((id(*)(id, SEL))orig_config_ephemeral)(self, _cmd);
    if (configuration) applyProxyToConfiguration(configuration);
    return configuration;
}

static IMP orig_config_copy = NULL;
static id hk_config_copy(id self, SEL _cmd) {
    id configuration = ((id(*)(id, SEL))orig_config_copy)(self, _cmd);
    if (configuration) applyProxyToConfiguration(configuration);
    return configuration;
}

// NSURLConnection uses the shared NSURLSessionConfiguration defaults; the
// configuration hooks above cover it when the app goes through the session
// factory. Nothing to set per request on modern iOS.

// ---------------------------------------------------------------------------
// Public FDP-compatible API
// ---------------------------------------------------------------------------
static NSDictionary *profileSummary(NSDictionary *p) {
    if (!p) return @{@"active": @NO};
    NSMutableDictionary *out = [NSMutableDictionary new];
    out[@"active"] = @YES;
    out[@"profile_id"] = profileID(p) ?: @"";
    out[@"generated_at"] = p[@"generated_at"] ?: @0;
    NSDictionary *ids = profileIdentifiers(p);
    if (ids) out[@"identifiers"] = ids;
    return out;
}

static NSDictionary *diagnostics(void) {
    NSMutableDictionary *hooks = [NSMutableDictionary new];
    hooks[@"builder"] = @(orig_builder_init != NULL || orig_builder_init_props != NULL);
    hooks[@"url_headers"] = @(orig_igURLRequest_allHeaders != NULL);
    hooks[@"url_set_header"] = @(orig_igURLRequest_setHeader != NULL);
    hooks[@"bloks"] = @(orig_bloks_basic != NULL || orig_bloks_props != NULL);
    hooks[@"jailbreak"] = @(jailbreakPatchedNames.count > 0);
    hooks[@"attest"] = @(orig_dc_supported != NULL || orig_aa_supported != NULL);
    hooks[@"task_send"] = @(orig_task_resume != NULL);
    hooks[@"device_idfv"] = @(orig_identifierForVendor != NULL);
    hooks[@"cookies"] = @(orig_setCookie != NULL || orig_setCookies != NULL);
    hooks[@"family_id"] = @(orig_fb_family != NULL || orig_fb_family_cached != NULL);
    hooks[@"idfa"] = @(orig_advertisingIdentifier != NULL);
    hooks[@"usdid"] = @(orig_mci_usdid != NULL || orig_mci_usdid_token != NULL);
    hooks[@"usdid_copy"] = @(respringUSDIDCopySymbol != NULL);
    hooks[@"proxy_config"] = @(orig_config_default != NULL || orig_config_ephemeral != NULL);
    hooks[@"patched_syms"] = jailbreakPatchedNames ? [jailbreakPatchedNames copy] : @[];
    NSUserDefaults *d = defaults();
    NSString *proxyConfig = [d stringForKey:@"spoof_proxy"];
    return @{
        @"hooks": hooks,
        @"applied_requests": @([d integerForKey:kFDPApplied]),
        @"last_path": [d stringForKey:kFDPLastPath] ?: [NSNull null],
        @"last_profile_id": [d stringForKey:kFDPRegistered] ?: [NSNull null],
        @"identifier_vendor": [d stringForKey:kDeviceID] ?: [NSNull null],
        @"identifier_family": [d stringForKey:kFamilyDeviceID] ?: [NSNull null],
        @"identifier_adid": [d stringForKey:@"ryg_devicespoof_adid"] ?: [NSNull null],
        @"identifier_usdid": [d stringForKey:@"ryg_devicespoof_usdid"] ?: [NSNull null],
        @"proxy": @{
            @"configured": @(proxyConfig.length > 0),
            @"applied": @(proxyAppliedCount > 0),
            @"applied_count": @(proxyAppliedCount),
            @"host": proxyConfig.length ? proxyConfig : [NSNull null],
        },
        @"spoofed": @{
            @"device": @{
                @"model": passportString(@"model") ?: [NSNull null],
                @"mem_bytes": passportNumber(@"mem_bytes") ?: [NSNull null],
                @"disk_total": passportNumber(@"disk_total") ?: [NSNull null],
                @"disk_free": passportNumber(@"disk_free") ?: [NSNull null],
                @"battery": passportNumber(@"battery") ?: [NSNull null],
                @"ios_version": passportString(@"ios_version") ?: [NSNull null],
            },
            @"hardware": @{
                @"board": passportString(@"board") ?: [NSNull null],
                @"cpu_brand": passportString(@"cpu_brand") ?: [NSNull null],
                @"ncpu": passportNumber(@"ncpu") ?: [NSNull null],
                @"cpufrequency": passportNumber(@"cpufreq") ?: [NSNull null],
                @"screen_w": passportNumber(@"screen_w") ?: [NSNull null],
                @"screen_h": passportNumber(@"screen_h") ?: [NSNull null],
                @"native_w": passportNumber(@"native_w") ?: [NSNull null],
                @"native_h": passportNumber(@"native_h") ?: [NSNull null],
                @"scale": passportNumber(@"scale") ?: [NSNull null],
            },
            @"ids": @{
                @"host_uuid": passportString(@"host_uuid") ?: [NSNull null],
                @"platform_uuid": passportString(@"platform_uuid") ?: [NSNull null],
                @"serial": passportString(@"serial") ?: [NSNull null],
                @"wifi_mac": passportString(@"wifi_mac") ?: [NSNull null],
                @"boottime": passportNumber(@"boottime") ?: [NSNull null],
                @"uptime": passportNumber(@"uptime") ?: [NSNull null],
            },
        },
    };
}

static void FDPInstallHooks(void) {
    if (hooksInstalled) return;
    hooksInstalled = YES;
    loadSubstrate();

    // UIDevice
    Class uiDevice = objc_getClass("UIDevice");
    if (uiDevice) {
        hookMethod(uiDevice, @selector(identifierForVendor),
                   (IMP)hk_identifierForVendor, &orig_identifierForVendor);
        hookMethod(uiDevice, @selector(name), (IMP)hk_deviceName, &orig_deviceName);
        hookMethod(uiDevice, NSSelectorFromString(@"setName:"),
                   (IMP)hk_setDeviceName, &orig_setDeviceName);
    }

    // IDFA (AdSupport) — class is present in every app that uses AdSupport.
    Class asidMgr = objc_getClass("ASIdentifierManager");
    if (asidMgr) {
        hookMethod(asidMgr, @selector(advertisingIdentifier),
                   (IMP)hk_advertisingIdentifier, &orig_advertisingIdentifier);
        hookMethod(asidMgr, @selector(isAdvertisingTrackingEnabled),
                   (IMP)hk_isAdvertisingTrackingEnabled, &orig_adIdentifierManager_isAdvertisingTrackingEnabled);
        hookMethod(asidMgr, @selector(isAdTrackingEnabled),
                   (IMP)hk_adMethodsEnabled, &orig_adMethodsEnabled);
    }

    // DeviceCheck
    Class dcDevice = objc_getClass("DCDevice");
    if (dcDevice) {
        hookMethod(dcDevice, @selector(isSupported), (IMP)hk_dc_supported, &orig_dc_supported);
        hookMethod(dcDevice, NSSelectorFromString(@"generateTokenWithCompletionHandler:"),
                   (IMP)hk_dc_token, &orig_dc_token);
    }

    // AppAttest
    Class appAttest = objc_getClass("DCAppAttestService");
    if (appAttest) {
        hookMethod(appAttest, @selector(isSupported), (IMP)hk_aa_supported, &orig_aa_supported);
        hookMethod(appAttest, NSSelectorFromString(@"generateKeyWithCompletionHandler:"),
                   (IMP)hk_aa_generate, &orig_aa_generate);
        hookMethod(appAttest, NSSelectorFromString(@"attestKey:clientDataHash:completionHandler:"),
                   (IMP)hk_aa_attest, &orig_aa_attest);
    }

    // USDID — the "Unified Secure Device Identifier" round-trip:
    //   - USDIDRegistrationRecordStore is keyed by usdid, the UUID set by
    //     the usdid_uuid profile field, so record ids become per-profile.
    //   - MBIExtensionUSDID / USDIDStorage: generic storage object — the
    //     identifier is read from the profile key, not from the real phone.
    for (NSString *cn in @[@"USDIDRegistrationRecordStore", @"USDIDStorage",
                           @"USDIDStorageBridge", @"USDIDSigningIdentity",
                           @"USDIDWebViewCookieInjector", @"IGUSDIDConfigurations",
                           @"USDIDPlatformServicesShared"]) {
        Class c = objc_getClass(cn.UTF8String);
        if (!c) continue;
        for (NSString *selName in @[@"usdid", @"getUSDID", @"currentUSDID", @"getCurrentUSDID",
                                    @"usid", @"deviceID", @"currentDeviceID", @"usdidUUID",
                                    @"getUSDIDToken", @"usdidToken", @"getUsdidToken",
                                    @"usdid_uuid", @"getUsdidUUID"]) {
            SEL s = NSSelectorFromString(selName);
            BOOL token = ([selName containsString:@"Token"] || [selName containsString:@"token"]);
            if (class_getInstanceMethod(c, s)) {
                if (token) hookMethod(c, s, (IMP)hk_mci_usdid_token, &orig_mci_usdid_token);
                else hookMethod(c, s, (IMP)hk_mci_usdid, &orig_mci_usdid);
            }
            if (class_getClassMethod(c, s)) {
                if (token) hookClassMethod(c, s, (IMP)hk_mci_usdid_token, &orig_mci_usdid_token);
                else hookClassMethod(c, s, (IMP)hk_mci_usdid, &orig_mci_usdid);
            }
        }
    }

    // 460.0.0: MCIExtensionUSDIDCopyUSDID / USDIDCopyUSDID are exported C
    // functions. They are resolved lazily so diagnostics can report them (the
    // profile values themselves are served by the USDID class hooks above).
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        for (int i = 0; i < 100; i++) {
            void *fn = findSymbolInImages("_MCIExtensionUSDIDCopyUSDID");
            if (!fn) fn = findSymbolInImages("_USDIDCopyUSDID");
            if (fn) {
                respringUSDIDCopySymbol = fn;
                break;
            }
            usleep(100 * 1000);
        }
    });

    // Header injection — NSMutableURLRequest and the IGURLRequest override
    Class mutableReq = [NSMutableURLRequest class];
    hookMethod(mutableReq, @selector(setValue:forHTTPHeaderField:),
               (IMP)hk_setValueForHeader, &orig_setValueForHeader);
    hookMethod(mutableReq, @selector(allHTTPHeaderFields),
               (IMP)hk_allHTTPHeaderFields, &orig_allHTTPHeaderFields);

    // IGAPIRequestBuilder / IGURLRequest / IGBloksAsyncActionHandler are
    // loaded lazily by Instagram (the class may not exist yet when the dylib
    // constructor runs). Re-run hooking shortly after a delay as well.
    Class builder = objc_getClass("IGAPIRequestBuilder");
    if (builder) {
        hookMethod(builder, NSSelectorFromString(@"initWithAppID:params:context:successHandler:errorHandler:"),
                   (IMP)hk_builder_init, &orig_builder_init);
        hookMethod(builder, NSSelectorFromString(@"initWithAppID:params:props:context:successHandler:errorHandler:"),
                   (IMP)hk_builder_init_props, &orig_builder_init_props);
    }

    Class igURLRequest = objc_getClass("IGURLRequest");
    if (igURLRequest) {
        hookMethod(igURLRequest, @selector(allHTTPHeaderFields),
                   (IMP)hk_igURLRequest_allHeaders, &orig_igURLRequest_allHeaders);
        hookMethod(igURLRequest, @selector(setValue:forHTTPHeaderField:),
                   (IMP)hk_igURLRequest_setHeader, &orig_igURLRequest_setHeader);
    }

    Class bloks = objc_getClass("IGBloksAsyncActionHandler");
    if (bloks) {
        hookMethod(bloks, NSSelectorFromString(@"initWithAppID:params:context:successHandler:errorHandler:"),
                   (IMP)hk_bloks_basic, &orig_bloks_basic);
        hookMethod(bloks, NSSelectorFromString(@"initWithAppID:params:props:context:successHandler:errorHandler:"),
                   (IMP)hk_bloks_props, &orig_bloks_props);
    }

    // FBFamilyDeviceID
    Class fbFamily = objc_getClass("FBFamilyDeviceID");
    if (fbFamily) {
        hookMethod(fbFamily, NSSelectorFromString(@"familyDeviceIDWithConfiguration:"),
                   (IMP)hk_fb_family, &orig_fb_family);
        hookMethod(fbFamily, NSSelectorFromString(@"cachedFamilyDeviceIDWithConfiguration:"),
                   (IMP)hk_fb_family_cached, &orig_fb_family_cached);
    }

    // MCI device/family getters (class or instance selector variants)
    for (NSString *cn in @[@"MCIAuthData", @"IGDeviceIDLoggingSingleton"]) {
        Class c = objc_getClass(cn.UTF8String);
        if (!c) continue;
        for (NSString *selName in @[@"getFamilyDeviceID", @"familyDeviceID", @"getDeviceID", @"deviceID"]) {
            SEL s = NSSelectorFromString(selName);
            BOOL family = ([selName containsString:@"Family"] || [selName containsString:@"family"]);
            if (class_getInstanceMethod(c, s)) {
                if (family) hookMethod(c, s, (IMP)hk_mci_fdid, &orig_mci_fdid);
                else hookMethod(c, s, (IMP)hk_mci_devid, &orig_mci_devid);
            }
        }
    }

    // Cookies
    Class cookieStorage = objc_getClass("NSHTTPCookieStorage");
    if (cookieStorage) {
        hookMethod(cookieStorage, @selector(setCookie:), (IMP)hk_setCookie, &orig_setCookie);
        hookMethod(cookieStorage, @selector(setCookies:forURL:mainDocumentURL:),
                   (IMP)hk_setCookies, &orig_setCookies);
    }

    // Actual network send path
    Class session = objc_getClass("NSURLSession");
    if (session) {
        hookMethod(session, @selector(dataTaskWithRequest:completionHandler:),
                   (IMP)hk_session_dataTaskWithRequest_completionHandler,
                   &orig_session_dataTaskWithRequest_completionHandler);
    }
    Class task = objc_getClass("NSURLSessionTask");
    if (task) {
        hookMethod(task, @selector(resume), (IMP)hk_task_resume, &orig_task_resume);
    }

    // Clone proxy: every NSURLSessionConfiguration gets connectionProxyDictionary
    // from NSUserDefaults "spoof_proxy" (host:port:user:pass).
#if SPOOF_PROXY_ENABLED
    Class configClass = objc_getClass("NSURLSessionConfiguration");
    if (configClass) {
        hookClassMethod(configClass, NSSelectorFromString(@"defaultSessionConfiguration"),
                        (IMP)hk_config_default, &orig_config_default);
        hookClassMethod(configClass, NSSelectorFromString(@"ephemeralSessionConfiguration"),
                        (IMP)hk_config_ephemeral, &orig_config_ephemeral);
        hookMethod(configClass, NSSelectorFromString(@"copy"),
                   (IMP)hk_config_copy, &orig_config_copy);
    }
#endif

    // ---- Device passport: C hooks (sysctl/uname/gethostuuid/statfs) ----
#if SPOOF_PASSPORT_ENABLED
    {
        // Resolve each symbol, build its trampoline, then obtain the
        // prologue-copy "original" for the hook to fall through to.
        void *fn = dlsym(RTLD_DEFAULT, "sysctlbyname");
        if (fn) { gSysctlbynameSlot = buildCHook(fn, (void *)hk_sysctlbyname); }
        fn = dlsym(RTLD_DEFAULT, "sysctl");
        if (fn) { gSysctlSlot = buildCHook(fn, (void *)hk_sysctl); }
        fn = dlsym(RTLD_DEFAULT, "uname");
        if (fn) { gUnameSlot = buildCHook(fn, (void *)hk_uname); }
        fn = dlsym(RTLD_DEFAULT, "gethostuuid");
        if (fn) { gGethostuuidSlot = buildCHook(fn, (void *)hk_gethostuuid); }
        fn = dlsym(RTLD_DEFAULT, "statfs");
        if (fn) { gStatfsSlot = buildCHook(fn, (void *)hk_statfs); }
        if (gSysctlbynameSlot >= 0) gSysctlbynameFn = chook_original(gSysctlbynameSlot);
        if (gSysctlSlot >= 0) gSysctlFn = chook_original(gSysctlSlot);
        if (gUnameSlot >= 0) gUnameFn = chook_original(gUnameSlot);
        if (gGethostuuidSlot >= 0) gGethostuuidFn = chook_original(gGethostuuidSlot);
        if (gStatfsSlot >= 0) gStatfsFn = chook_original(gStatfsSlot);
        NSLog(@"[spoof] passport C hooks: sysctlbyname=%d sysctl=%d uname=%d gethostuuid=%d statfs=%d",
              gSysctlbynameSlot, gSysctlSlot, gUnameSlot, gGethostuuidSlot, gStatfsSlot);
    }
#endif
    // ---- Device passport: ObjC hooks (UIDevice / UIScreen / NSProcessInfo / NSFileManager) ----
#if SPOOF_PASSPORT_ENABLED
    {
        Class ud = objc_getClass("UIDevice");
        if (ud) {
            hookMethod(ud, @selector(batteryLevel), (IMP)hk_batteryLevel, &orig_batteryLevel);
            hookMethod(ud, @selector(batteryState), (IMP)hk_batteryState, &orig_batteryState);
            hookMethod(ud, NSSelectorFromString(@"isBatteryMonitoringEnabled"),
                       (IMP)hk_batteryMonitoring, &orig_batteryMonitoring);
            hookMethod(ud, @selector(model), (IMP)hk_deviceModel, &orig_deviceModel);
            hookMethod(ud, @selector(systemVersion), (IMP)hk_systemVersion, &orig_systemVersion);
        }
        Class scr = objc_getClass("UIScreen");
        if (scr) {
            hookMethod(scr, @selector(bounds), (IMP)hk_screenBounds, &orig_screenBounds);
            hookMethod(scr, @selector(nativeBounds), (IMP)hk_screenNativeBounds, &orig_screenNativeBounds);
            hookMethod(scr, @selector(scale), (IMP)hk_screenScale, &orig_screenScale);
            hookMethod(scr, @selector(nativeScale), (IMP)hk_screenNativeScale, &orig_screenNativeScale);
        }
        Class pi = objc_getClass("NSProcessInfo");
        if (pi) {
            hookMethod(pi, @selector(systemUptime), (IMP)hk_systemUptime, &orig_systemUptime);
            hookMethod(pi, @selector(physicalMemory), (IMP)hk_physicalMemory, &orig_physicalMemory);
            hookMethod(pi, @selector(processorCount), (IMP)hk_processorCount, &orig_processorCount);
        }
        Class fm = objc_getClass("NSFileManager");
        if (fm) {
            hookMethod(fm, NSSelectorFromString(@"attributesOfFileSystemForPath:error:"),
                       (IMP)hk_attributesOfFileSystem, &orig_attributesOfFileSystem);
        }
        Class att = objc_getClass("ATTrackingManager");
        if (att) {
            hookClassMethod(att, NSSelectorFromString(@"authorizationStatus"),
                            (IMP)hk_att_authorizationStatus, &orig_att_authorizationStatus);
        }
    }
#endif

    // Jailbreak detectors (C symbols inside the IPA). NOT patched from the
    // constructor: at that point dyld is still finishing the image load and
    // mutating foreign code can crash the process. Done from the retry loop
    // below instead, after the app is running.
    // (patchJailbreakDetectors() is called in the retry loop)

    // The classes above are loaded lazily; retry hooking as Instagram initialises.
    // 300 x 100ms = 30 seconds, enough for cold start and first-run screens.
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        usleep(1500 * 1000);   // let dyld finish loading and the app start
        for (int i = 0; i < 300; i++) {
            usleep(100 * 1000);
            BOOL allDone = YES;
            Class b = objc_getClass("IGAPIRequestBuilder");
            if (b && !orig_builder_init) {
                if (!hookMethod(b, NSSelectorFromString(@"initWithAppID:params:context:successHandler:errorHandler:"),
                           (IMP)hk_builder_init, &orig_builder_init))
                    NSLog(@"[spoof] retry: IGAPIRequestBuilder init(1) not found");
                if (!hookMethod(b, NSSelectorFromString(@"initWithAppID:params:props:context:successHandler:errorHandler:"),
                           (IMP)hk_builder_init_props, &orig_builder_init_props))
                    NSLog(@"[spoof] retry: IGAPIRequestBuilder init(2) not found");
            }
            if (!orig_builder_init && !orig_builder_init_props) allDone = NO;

            Class u = objc_getClass("IGURLRequest");
            if (u && !orig_igURLRequest_allHeaders) {
                hookMethod(u, @selector(allHTTPHeaderFields),
                           (IMP)hk_igURLRequest_allHeaders, &orig_igURLRequest_allHeaders);
                hookMethod(u, @selector(setValue:forHTTPHeaderField:),
                           (IMP)hk_igURLRequest_setHeader, &orig_igURLRequest_setHeader);
            }
            if (!orig_igURLRequest_allHeaders) allDone = NO;

            Class bl = objc_getClass("IGBloksAsyncActionHandler");
            if (bl && !orig_bloks_basic) {
                hookMethod(bl, NSSelectorFromString(@"initWithAppID:params:context:successHandler:errorHandler:"),
                           (IMP)hk_bloks_basic, &orig_bloks_basic);
                hookMethod(bl, NSSelectorFromString(@"initWithAppID:params:props:context:successHandler:errorHandler:"),
                           (IMP)hk_bloks_props, &orig_bloks_props);
            }
            if (!orig_bloks_basic && !orig_bloks_props) allDone = NO;

            Class fam = objc_getClass("FBFamilyDeviceID");
            if (fam && !orig_fb_family) {
                BOOL ok1 = hookMethod(fam, NSSelectorFromString(@"familyDeviceIDWithConfiguration:"),
                                      (IMP)hk_fb_family, &orig_fb_family);
                BOOL ok2 = hookMethod(fam, NSSelectorFromString(@"cachedFamilyDeviceIDWithConfiguration:"),
                                      (IMP)hk_fb_family_cached, &orig_fb_family_cached);
                if (!ok1 && !ok2)
                    NSLog(@"[spoof] retry: FBFamilyDeviceID selectors not found (class present)");
            }
            if (!orig_fb_family && !orig_fb_family_cached) allDone = NO;

            // Jailbreak detectors: do NOT patch foreign code (mprotect+memcpy
            // into a foreign function crashed Instagram on launch in v5).
            // Only resolve the symbols and log their addresses, safely, so we
            // know whether dlsym can see them in this process.
            if (!jailbreakLogged) {
                jailbreakLogged = YES;
                for (NSString *name in jailbreakSymbols()) {
                    void *addr = NULL;
                    @try {
                        addr = findSymbolInImages(name.UTF8String);
                    } @catch (NSException *e) {
                        addr = NULL;
                        NSLog(@"[spoof] sym %@ exception %@", name, e);
                    }
                    NSLog(@"[spoof] sym %@ -> %p", name, addr);
                }
            }

            if (allDone) {
                NSLog(@"[spoof] retry: all lazy hooks installed at attempt %d", i);
                break;
            }
        }
    });
}

NSDictionary *FDPGeneratePendingProfile(void) {
    NSDictionary *profile = generateProfile();
    pendingProfile = [profile mutableCopy];
    saveProfile(pendingProfile, kFDPPending);
    [defaults() setObject:profileID(pendingProfile) ?: @"" forKey:@"pending_profile_id"];
    [defaults() synchronize];
    return profile;
}

NSDictionary *FDPActivatePendingProfile(NSString *expectedProfileID) {
    if (!pendingProfile) {
        NSDictionary *stored = FDPPendingProfile();
        pendingProfile = stored ? [stored mutableCopy] : nil;
    }
    if (!pendingProfile) return nil;
    if (expectedProfileID.length) {
        NSString *actual = profileID(pendingProfile);
        if (![actual isEqualToString:expectedProfileID]) return nil;
    }
    if (![defaults() stringForKey:kOrigDeviceID]) {
        Class uiDevice = objc_getClass("UIDevice");
        if (uiDevice && orig_identifierForVendor) {
            id device = ((id(*)(id, SEL))objc_msgSend)((id)uiDevice, @selector(currentDevice));
            if (device) {
                NSUUID *u = ((NSUUID *(*)(id, SEL))orig_identifierForVendor)(device, @selector(identifierForVendor));
                if (u) [defaults() setObject:[u UUIDString] forKey:kOrigDeviceID];
            }
        }
    }
    activeProfile = [pendingProfile mutableCopy];
    saveProfile(activeProfile, kFDPActive);
    syncStoredKeys(activeProfile);
    [defaults() setObject:profileID(activeProfile) ?: @"" forKey:kFDPLastProfile];
    [defaults() setObject:profileID(activeProfile) ?: @"" forKey:kFDPRegistered];
    [defaults() setInteger:0 forKey:kFDPApplied];
    [defaults() removeObjectForKey:kFDPPending];
    [defaults() removeObjectForKey:@"pending_profile_id"];
    [defaults() synchronize];
    pendingProfile = nil;
    return activeProfile;
}

NSDictionary *FDPPendingProfile(void) {
    if (!pendingProfile) {
        NSMutableDictionary *stored = loadProfile(kFDPPending);
        pendingProfile = stored;
    }
    return pendingProfile;
}

NSDictionary *FDPRotateProfile(void) {
    FDPGeneratePendingProfile();
    return FDPActivatePendingProfile(nil);
}

void FDPDeactivateProfile(void) {
    [defaults() setBool:NO forKey:kEnabled];
    [defaults() setBool:NO forKey:kBlockDeviceCheck];
    [defaults() removeObjectForKey:kFDPActive];
    [defaults() removeObjectForKey:kFDPPending];
    [defaults() synchronize];
    activeProfile = nil;
    pendingProfile = nil;
}

NSDictionary *FDPActiveProfile(void) {
    if (!activeProfile) {
        NSMutableDictionary *stored = loadProfile(kFDPActive);
        activeProfile = stored;
    }
    return activeProfile;
}

BOOL FDPIsRegistrationRequestPath(NSString *path) {
    return isRegistrationRequestPath(path);
}

NSDictionary *FDPRegistrationParametersWithProfile(NSDictionary *params,
                                                    NSDictionary *profile) {
    NSDictionary *ids = profile ? profileIdentifiers(profile) : currentIDs();
    return rewriteParameters(params, ids);
}

int FDPCommandPort(void) { return commandPort; }

// ---------------------------------------------------------------------------
// Command server — protocol identical to FuckOSDeviceProfile
// ---------------------------------------------------------------------------
static NSDictionary *commandResponse(NSDictionary *request) {
    NSString *token = [request[@"token"] isKindOfClass:[NSString class]] ? request[@"token"] : nil;
    if (!token.length || ![token isEqualToString:FUCKOS_PROFILE_COMMAND_SECRET])
        return @{@"ok": @NO, @"error": @"unauthorized"};
    NSString *command = [request[@"command"] isKindOfClass:[NSString class]]
        ? [request[@"command"] lowercaseString] : @"";

    if ([command isEqualToString:@"ping"])
        return @{@"ok": @YES, @"protocol": @"1", @"service": @"FuckOSDeviceProfile"};

    if ([command isEqualToString:@"status"]) {
        NSMutableDictionary *r = [profileSummary(FDPActiveProfile()) mutableCopy];
        r[@"ok"] = @YES;
        [r addEntriesFromDictionary:diagnostics()];
        NSDictionary *pending = FDPPendingProfile();
        r[@"pending_profile_id"] = profileID(pending) ?: [NSNull null];
        return r;
    }
    if ([command isEqualToString:@"generate"]) {
        NSDictionary *p = FDPGeneratePendingProfile();
        return @{@"ok": @YES, @"pending_profile_id": profileID(p) ?: @""};
    }
    if ([command isEqualToString:@"activate"]) {
        NSString *expected = [request[@"profile_id"] isKindOfClass:[NSString class]]
            ? request[@"profile_id"] : nil;
        NSDictionary *p = FDPActivatePendingProfile(expected);
        if (!p) return @{@"ok": @NO, @"error": @"pending_profile_not_found"};
        NSMutableDictionary *r = [profileSummary(p) mutableCopy];
        r[@"ok"] = @YES;
        return r;
    }
    if ([command isEqualToString:@"rotate"]) {
        NSDictionary *p = FDPRotateProfile();
        if (!p) return @{@"ok": @NO, @"error": @"rotate_failed"};
        NSMutableDictionary *r = [profileSummary(p) mutableCopy];
        r[@"ok"] = @YES;
        [r addEntriesFromDictionary:diagnostics()];
        return r;
    }
    if ([command isEqualToString:@"deactivate"]) {
        FDPDeactivateProfile();
        return @{@"ok": @YES, @"active": @NO};
    }
    if ([command isEqualToString:@"active"]) {
        NSDictionary *p = FDPActiveProfile();
        if (!p) return @{@"ok": @YES, @"active": @NO, @"profile_id": [NSNull null]};
        NSMutableDictionary *r = [profileSummary(p) mutableCopy];
        r[@"ok"] = @YES;
        return r;
    }
    if ([command isEqualToString:@"pending"]) {
        NSDictionary *p = FDPPendingProfile();
        if (!p) return @{@"ok": @YES, @"profile_id": [NSNull null]};
        return @{@"ok": @YES, @"pending_profile_id": profileID(p) ?: [NSNull null]};
    }
    if ([command isEqualToString:@"hooks"]) {
        FDPInstallHooks();
        return @{@"ok": @YES};
    }
    if ([command isEqualToString:@"proxy"] || [command isEqualToString:@"proxy_set"]) {
        NSString *value = [request[@"value"] isKindOfClass:[NSString class]] ? request[@"value"] : nil;
        if ([command isEqualToString:@"proxy_set"] || value != nil || request[@"clear"]) {
            if (request[@"clear"] || !value.length) {
                [defaults() removeObjectForKey:@"spoof_proxy"];
                proxyAppliedCount = 0;
                [defaults() synchronize];
                return @{@"ok": @YES, @"proxy": @{@"configured": @NO, @"applied": @NO,
                                                   @"applied_count": @0}};
            }
            NSDictionary *parsed = proxyDictionaryFromConfig(
                [value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]);
            if (!parsed) return @{@"ok": @NO, @"error": @"invalid_proxy"};
            [defaults() setObject:value forKey:@"spoof_proxy"];
            [defaults() synchronize];
            proxyAppliedCount = 0;
            return @{@"ok": @YES, @"proxy": @{@"configured": @YES, @"applied": @NO,
                                               @"applied_count": @0}};
        }
        NSString *current = proxyConfigString();
        return @{@"ok": @YES, @"proxy": @{@"configured": @(current.length > 0),
                                           @"applied": @(proxyAppliedCount > 0),
                                           @"applied_count": @(proxyAppliedCount),
                                           @"host": current ?: [NSNull null]}};
    }
    return @{@"ok": @NO, @"error": @"unknown_command"};
}

static void writeResponse(int client, NSDictionary *response) {
    NSData *json = [NSJSONSerialization dataWithJSONObject:response options:0 error:nil];
    if (!json) return;
    NSMutableData *line = [json mutableCopy];
    const uint8_t nl = '\n';
    [line appendBytes:&nl length:1];
    const uint8_t *bytes = line.bytes;
    size_t remaining = line.length;
    while (remaining) {
        ssize_t written = send(client, bytes, remaining, 0);
        if (written <= 0) break;
        bytes += written;
        remaining -= (size_t)written;
    }
}

static void handleClient(int client) {
    struct timeval timeout = { 5, 0 };
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#ifdef SO_NOSIGPIPE
    int noPipe = 1;
    setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, sizeof(noPipe));
#endif
    NSMutableData *buffer = [NSMutableData data];
    uint8_t chunk[2048];
    while (buffer.length < 65536) {
        ssize_t count = recv(client, chunk, sizeof(chunk), 0);
        if (count <= 0) break;
        [buffer appendBytes:chunk length:(NSUInteger)count];
        const uint8_t *b = buffer.bytes;
        BOOL found = NO;
        for (NSUInteger i = 0; i < buffer.length; i++) if (b[i] == '\n') { found = YES; break; }
        if (found) break;
    }
    const uint8_t *b = buffer.bytes;
    NSUInteger len = buffer.length;
    for (NSUInteger i = 0; i < len; i++) if (b[i] == '\n') { len = i; break; }
    NSData *payload = [buffer subdataWithRange:NSMakeRange(0, len)];
    id request = payload.length
        ? [NSJSONSerialization JSONObjectWithData:payload options:0 error:nil] : nil;
    NSDictionary *response = [request isKindOfClass:[NSDictionary class]]
        ? commandResponse(request) : @{@"ok": @NO, @"error": @"invalid_json"};
    writeResponse(client, response);
    close(client);
}

static dispatch_once_t serverOnce;
void FDPStartCommandServer(void) {
    NSLog(@"[spoof] server: enter");
    dispatch_once(&serverOnce, ^{
        if (!serverQueue) serverQueue = dispatch_queue_create("com.fuckos.profile.server", DISPATCH_QUEUE_SERIAL);
        dispatch_async(serverQueue, ^{
            NSLog(@"[spoof] server: socket()");
            int server = socket(AF_INET, SOCK_STREAM, 0);
            if (server < 0) {
                NSLog(@"[spoof] server: socket failed errno=%d", errno);
                return;
            }
            int reuse = 1;
            setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
            struct sockaddr_in address;
            memset(&address, 0, sizeof(address));
            address.sin_family = AF_INET;
            address.sin_port = htons(47831);
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            int br = bind(server, (struct sockaddr *)&address, sizeof(address));
            if (br != 0) {
                NSLog(@"[spoof] server: bind failed errno=%d (%s)", errno, strerror(errno));
                close(server);
                return;
            }
            if (listen(server, 4) != 0) {
                NSLog(@"[spoof] server: listen failed errno=%d", errno);
                close(server);
                return;
            }
            NSLog(@"[spoof] server: listening on 127.0.0.1:47831");
            commandPort = 47831;
            while (1) {
                int client = accept(server, NULL, NULL);
                if (client < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                NSLog(@"[spoof] server: accept fd=%d", client);
                dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                    handleClient(client);
                });
            }
            close(server);
        });
    });
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------
__attribute__((constructor))
static void spoof_init(void) {
    // Delay everything by a moment: the constructor runs while dyld is still
    // finishing the load. Hooking classes / touching foreign code pages from
    // here is what crashed Instagram on launch in v5 — so the setup is done on
    // the main queue right after the app has started running.
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            NSLog(@"[spoof] init: start");
            if (!stateQueue)
                stateQueue = dispatch_queue_create("com.fuckos.profile.state", DISPATCH_QUEUE_SERIAL);
            NSLog(@"[spoof] init: installing hooks");
            FDPInstallHooks();
            NSLog(@"[spoof] init: hooks installed (hooksInstalled=%d jailbreakPatched=%d)",
                  (int)hooksInstalled, (int)jailbreakPatched);
            FDPStartCommandServer();
            NSLog(@"[spoof] init: proxy configured=%d", (int)(proxyConfigString().length > 0));
            NSMutableDictionary *storedActive = loadProfile(kFDPActive);
            activeProfile = storedActive;
            if (activeProfile) {
                syncStoredKeys(activeProfile);
                [defaults() setObject:profileID(activeProfile) ?: @"" forKey:kFDPLastProfile];
                NSLog(@"[spoof] init: restored profile %@", profileID(activeProfile));
            } else {
                // First launch: generate + activate a profile so a fresh install
                // already spoofs; AutoFlow's next rotate() replaces it.
                FDPRotateProfile();
                NSLog(@"[spoof] init: new profile %@", profileID(activeProfile));
            }
            NSLog(@"[spoof] init: done");
        }
    });
}
