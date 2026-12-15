// WABotox: keeps WhatsApp / WhatsApp Business young on older iOS versions.
// Loaded into WhatsApp and WhatsApp Business only (see WABotox.plist).
//
// OS primitives: the version is spoofed only when the CALLER is code that ships
//          inside the app bundle (main binary, SharedModules, bundled frameworks).
//          System frameworks keep seeing the real OS.
// App hooks: WhatsApp-specific reporting setters and the expired-build state machine.
// Truthful on purpose: __availability_version_check, _swift_stdlib_operatingSystemVersion,
//          kern.osproductversion (only consumer is an availability probe), and the
//          METAAvailability / METAOSBuildIsAtLeast helpers.
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <mach-o/getsect.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <dlfcn.h>
#import <errno.h>
#import <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>
#import <stdatomic.h>
#import <substrate.h>
#if __has_feature(ptrauth_calls)
#import <ptrauth.h>
#endif

#ifndef WAB_DEBUG
#define WAB_DEBUG 0
#endif

#ifndef WAB_TWEAK_VERSION
#define WAB_TWEAK_VERSION "1.1.7"
#endif

#ifndef WAB_VERSION
#define WAB_VERSION "27.2.1"
#endif
#ifndef WAB_BUILD
#define WAB_BUILD "24B156"
#endif
#ifndef WAB_DARWIN
#define WAB_DARWIN "27.2.0"
#endif

// CFNetwork build that ships with the reported iOS; it appears in the system default user agent
// ("<app>/<build> CFNetwork/<this> Darwin/<WAB_DARWIN>") and maps one-to-one to an iOS release.
#ifndef WAB_CFNETWORK
#define WAB_CFNETWORK "3896.200.52"
#endif

#pragma mark - State

static BOOL gSpoof;        // report the fake OS (only when the real OS is older)
static NSOperatingSystemVersion gFake;
static NSString *gFakeVersion;  // "27.2.1"
static NSString *gFakeBuild;    // "24B156"
static char gFakeBuildC[32];
static char gFakeDarwinC[32];
static CFStringRef gFakeCFNetworkVersion;
static __thread int gTruth;     // >0 while an availability helper runs
// For the in-app browser user agent ("CPU iPhone OS 17_1_1"), which WebKit builds itself.
static NSString *gRealDotted, *gRealUnderscored, *gFakeUnderscored;

#pragma mark - Logging

// Off in release builds. Build with WAB_DEBUG=1 to write
//   <app container>/Library/Caches/WABotox.log
// which proves injection, which hooks landed and which alert was suppressed.
static int gSuppressedAlerts;

#if WAB_DEBUG
static char gLogPath[PATH_MAX];
static FILE *gLogFP;

static void WABLogOpen(void) {
	const char *home = getenv("HOME");
	if (!home) return;
	snprintf(gLogPath, sizeof(gLogPath), "%s/Library/Caches/WABotox.log", home);
	struct stat st;
	if (stat(gLogPath, &st) == 0 && st.st_size > 512 * 1024) unlink(gLogPath);
	gLogFP = fopen(gLogPath, "a");
}

static void WABLog(const char *fmt, ...) {
	if (!gLogFP) return;
	time_t now = time(NULL);
	struct tm tmv;
	localtime_r(&now, &tmv);
	fprintf(gLogFP, "[%02d:%02d:%02d] ", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
	va_list ap;
	va_start(ap, fmt);
	vfprintf(gLogFP, fmt, ap);
	va_end(ap);
	fputc('\n', gLogFP);
	fflush(gLogFP);
}
#else
static inline void WABLogOpen(void) {}
static inline void WABLog(const char *fmt, ...) { (void)fmt; }
#endif

#pragma mark - Caller filtering

enum { WABCallerApp = 1, WABCallerCFNetwork = 2 };
typedef struct { uintptr_t lo, hi; int kind; } WABRange;
#define WAB_MAX_RANGES 96
static WABRange gRanges[WAB_MAX_RANGES];
static _Atomic int gRangeCount;
static char gBundleDir[PATH_MAX];
static size_t gBundleDirLen;

// dyld may report the same file as /private/var/… or /var/…
static const char *WABNormPath(const char *p) {
	return (p && strncmp(p, "/private/var/", 13) == 0) ? p + 8 : p;
}

static void WABImageAdded(const struct mach_header *mh, intptr_t slide) {
	Dl_info info;
	if (!dladdr(mh, &info) || !info.dli_fname) return;
	Dl_info me;
	if (dladdr((void *)&WABImageAdded, &me) && me.dli_fbase == (void *)mh) return;

	const char *path = WABNormPath(info.dli_fname);
	int kind = 0;
	if (gBundleDirLen && strncmp(path, gBundleDir, gBundleDirLen) == 0 && path[gBundleDirLen] == '/')
		kind = WABCallerApp;
	else if (strstr(info.dli_fname, "/CFNetwork.framework/CFNetwork"))
		kind = WABCallerCFNetwork;
	if (!kind) return;

	const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
	if (mh64->magic != MH_MAGIC_64) return;
	const struct load_command *lc = (const struct load_command *)(mh64 + 1);
	for (uint32_t i = 0; i < mh64->ncmds; i++, lc = (const struct load_command *)((const char *)lc + lc->cmdsize)) {
		if (lc->cmd != LC_SEGMENT_64) continue;
		const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
		if (strcmp(seg->segname, "__TEXT") != 0) continue;
		int n = atomic_load(&gRangeCount);
		if (n >= WAB_MAX_RANGES) return;
		gRanges[n].lo = (uintptr_t)seg->vmaddr + (uintptr_t)slide;
		gRanges[n].hi = gRanges[n].lo + (uintptr_t)seg->vmsize;
		gRanges[n].kind = kind;
		atomic_store(&gRangeCount, n + 1);
		return;
	}
}

static inline int WABCallerKind(void *ra) {
#if __has_feature(ptrauth_calls)
	ra = ptrauth_strip(ra, ptrauth_key_return_address);
#endif
	uintptr_t a = (uintptr_t)ra;
	int n = atomic_load(&gRangeCount);
	for (int i = 0; i < n; i++)
		if (a >= gRanges[i].lo && a < gRanges[i].hi) return gRanges[i].kind;
	return 0;
}

#define WAB_FROM(mask) (gSpoof && gTruth == 0 && (WABCallerKind(__builtin_return_address(0)) & (mask)))
#define WAB_FROM_APP() WAB_FROM(WABCallerApp)

#pragma mark - Helpers

static int WABWriteString(const char *s, void *oldp, size_t *oldlenp) {
	size_t need = strlen(s) + 1;
	if (!oldlenp) return 0;
	if (!oldp) { *oldlenp = need; return 0; }
	if (*oldlenp < need) {
		memcpy(oldp, s, *oldlenp);
		errno = ENOMEM;
		return -1;
	}
	memcpy(oldp, s, need);
	*oldlenp = need;
	return 0;
}

// "Darwin Kernel Version 21.6.0: ..." -> "Darwin Kernel Version 27.2.0: ..."
static void WABRewriteKernelVersion(char *buf, size_t cap) {
	static const char prefix[] = "Darwin Kernel Version ";
	char *p = strstr(buf, prefix);
	if (!p) return;
	p += sizeof(prefix) - 1;
	char *end = p;
	while (*end && *end != ':' && *end != ' ') end++;
	char tail[512];
	strlcpy(tail, end, sizeof(tail));
	size_t room = cap - (size_t)(p - buf);
	snprintf(p, room, "%s%s", gFakeDarwinC, tail);
}

static BOOL WABIsSystemVersionDict(CFTypeRef obj) {
	if (!obj || CFGetTypeID(obj) != CFDictionaryGetTypeID()) return NO;
	CFDictionaryRef d = (CFDictionaryRef)obj;
	return CFDictionaryContainsKey(d, CFSTR("ProductVersion")) && CFDictionaryContainsKey(d, CFSTR("ProductBuildVersion"));
}

static NSComparisonResult WABCompare(NSOperatingSystemVersion a, NSOperatingSystemVersion b) {
	if (a.majorVersion != b.majorVersion) return a.majorVersion < b.majorVersion ? NSOrderedAscending : NSOrderedDescending;
	if (a.minorVersion != b.minorVersion) return a.minorVersion < b.minorVersion ? NSOrderedAscending : NSOrderedDescending;
	if (a.patchVersion != b.patchVersion) return a.patchVersion < b.patchVersion ? NSOrderedAscending : NSOrderedDescending;
	return NSOrderedSame;
}

#pragma mark - C primitives

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int hook_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
	if (name && !newp && gSpoof && gTruth == 0) {
		int kind = WABCallerKind(__builtin_return_address(0));
		if (kind & WABCallerApp) {
			if (strcmp(name, "kern.osversion") == 0) return WABWriteString(gFakeBuildC, oldp, oldlenp);
			if (strcmp(name, "kern.osrelease") == 0) return WABWriteString(gFakeDarwinC, oldp, oldlenp);
			if (strcmp(name, "kern.version") == 0) {
				char buf[512] = {0};
				size_t len = sizeof(buf) - 1;
				if (orig_sysctlbyname(name, buf, &len, NULL, 0) == 0) {
					WABRewriteKernelVersion(buf, sizeof(buf));
					return WABWriteString(buf, oldp, oldlenp);
				}
			}
		} else if ((kind & WABCallerCFNetwork) && strcmp(name, "kern.osrelease") == 0) {
			return WABWriteString(gFakeDarwinC, oldp, oldlenp);
		}
	}
	return orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int hook_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
	if (name && namelen == 2 && name[0] == CTL_KERN && !newp && gSpoof && gTruth == 0) {
		int kind = WABCallerKind(__builtin_return_address(0));
		if (kind & WABCallerApp) {
			if (name[1] == KERN_OSVERSION) return WABWriteString(gFakeBuildC, oldp, oldlenp);
			if (name[1] == KERN_OSRELEASE) return WABWriteString(gFakeDarwinC, oldp, oldlenp);
			if (name[1] == KERN_VERSION) {
				char buf[512] = {0};
				size_t len = sizeof(buf) - 1;
				if (orig_sysctl(name, namelen, buf, &len, NULL, 0) == 0) {
					WABRewriteKernelVersion(buf, sizeof(buf));
					return WABWriteString(buf, oldp, oldlenp);
				}
			}
		} else if ((kind & WABCallerCFNetwork) && name[1] == KERN_OSRELEASE) {
			return WABWriteString(gFakeDarwinC, oldp, oldlenp);
		}
	}
	return orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
}

static int (*orig_uname)(struct utsname *);
static int hook_uname(struct utsname *u) {
	int r = orig_uname(u);
	if (r == 0 && u && WAB_FROM(WABCallerApp | WABCallerCFNetwork)) {
		strlcpy(u->release, gFakeDarwinC, sizeof(u->release));
		WABRewriteKernelVersion(u->version, sizeof(u->version));
	}
	return r;
}

// SharedModules reads SystemVersion.plist through CFReadStream + CFPropertyListCreateWithData.
static CFPropertyListRef (*orig_CFPropertyListCreateWithData)(CFAllocatorRef, CFDataRef, CFOptionFlags, CFPropertyListFormat *, CFErrorRef *);
static CFPropertyListRef hook_CFPropertyListCreateWithData(CFAllocatorRef alloc, CFDataRef data, CFOptionFlags opts, CFPropertyListFormat *fmt, CFErrorRef *err) {
	CFPropertyListRef r = orig_CFPropertyListCreateWithData(alloc, data, opts, fmt, err);
	if (r && WAB_FROM_APP() && WABIsSystemVersionDict(r)) {
		CFMutableDictionaryRef m = CFDictionaryCreateMutableCopy(alloc, 0, (CFDictionaryRef)r);
		if (m) {
			CFDictionarySetValue(m, CFSTR("ProductVersion"), (__bridge CFStringRef)gFakeVersion);
			CFDictionarySetValue(m, CFSTR("ProductBuildVersion"), (__bridge CFStringRef)gFakeBuild);
			CFRelease(r);
			return m;
		}
	}
	return r;
}

// CFNetwork builds its default user agent from its own bundle version; keep it consistent with the
// reported Darwin version. Only CFNetwork asking about the CFNetwork bundle is affected.
static CFTypeRef (*orig_CFBundleGetValueForInfoDictionaryKey)(CFBundleRef, CFStringRef);
static CFTypeRef hook_CFBundleGetValueForInfoDictionaryKey(CFBundleRef bundle, CFStringRef key) {
	if (bundle && key && gFakeCFNetworkVersion && WAB_FROM(WABCallerCFNetwork) && CFEqual(key, kCFBundleVersionKey)) {
		CFStringRef ident = CFBundleGetIdentifier(bundle);
		if (ident && CFEqual(ident, CFSTR("com.apple.CFNetwork")))
			return gFakeCFNetworkVersion;
	}
	return orig_CFBundleGetValueForInfoDictionaryKey(bundle, key);
}

#pragma mark - Availability helpers

// Meta's own availability helpers. Kept truthful so the app's feature gating keeps working,
// but logged (first calls only) because they are a known candidate for the OS-deprecation gate.
typedef long (*WABGenericFn)(long, long, long, long, long, long, long, long);
static WABGenericFn orig_METAAvailability;
static long hook_METAAvailability(long a, long b, long c, long d, long e, long f, long g, long h) {
	gTruth++;
	long r = orig_METAAvailability(a, b, c, d, e, f, g, h);
	gTruth--;
	static _Atomic int logged;
	if (atomic_fetch_add(&logged, 1) < 20) WABLog("METAAvailability(%ld) -> %ld", a, r);
	return r;
}
static WABGenericFn orig_METAOSBuildIsAtLeast;
static long hook_METAOSBuildIsAtLeast(long a, long b, long c, long d, long e, long f, long g, long h) {
	gTruth++;
	long r = orig_METAOSBuildIsAtLeast(a, b, c, d, e, f, g, h);
	gTruth--;
	static _Atomic int logged;
	if (atomic_fetch_add(&logged, 1) < 40) WABLog("METAOSBuildIsAtLeast(%ld, %ld) -> %ld", a, b, r);
	return r;
}

// Swift's `#available(iOS 15.5, *)` never reaches NSProcessInfo: it lands in dyld's
// _availability_version_check, which the first version of this tweak deliberately left truthful.
// That is the one gate a primitive-level spoof cannot see, so it is answered here - capped at
// WAB_AVAIL_CAP_* on purpose: claiming iOS 27 would unlock code paths whose APIs do not exist
// on the real OS and crash the app.
#ifndef WAB_AVAIL_CAP_MAJOR
#define WAB_AVAIL_CAP_MAJOR 15
#endif
#ifndef WAB_AVAIL_CAP_MINOR
#define WAB_AVAIL_CAP_MINOR 5
#endif

typedef struct { uint32_t platform; uint32_t version; } WABBuildVersion;
static bool (*orig_availabilityCheck)(uint32_t, WABBuildVersion *);
static bool hook_availabilityCheck(uint32_t count, WABBuildVersion *versions) {
	bool r = orig_availabilityCheck ? orig_availabilityCheck(count, versions) : true;
	if (r || !gSpoof || gTruth != 0 || !versions || count == 0) return r;
	if (!(WABCallerKind(__builtin_return_address(0)) & WABCallerApp)) return r;
	for (uint32_t i = 0; i < count; i++) {
		if (versions[i].platform != 2) return r;  // PLATFORM_IOS only
		uint32_t major = versions[i].version >> 16;
		uint32_t minor = (versions[i].version >> 8) & 0xFF;
		if (major > WAB_AVAIL_CAP_MAJOR || (major == WAB_AVAIL_CAP_MAJOR && minor > WAB_AVAIL_CAP_MINOR))
			return r;
	}
	static _Atomic int logged;
	if (atomic_fetch_add(&logged, 1) < 20)
		WABLog("availability spoof hit: first request %u.%u -> true", versions[0].version >> 16, (versions[0].version >> 8) & 0xFF);
	return true;
}

// Never patch a symbol that is only a `b <shared stub>` thunk: the target is folded with unrelated code.
static BOOL WABHookExport(const char *symbol, void *replacement, void **orig) {
	void *p = dlsym(RTLD_DEFAULT, symbol);
	if (!p) {
		WABLog("export missing: %s", symbol);
		return NO;
	}
#if __has_feature(ptrauth_calls)
	uint32_t insn = *(const uint32_t *)ptrauth_strip(p, ptrauth_key_function_pointer);
#else
	uint32_t insn = *(const uint32_t *)p;
#endif
	if ((insn & 0xFC000000) == 0x14000000) {
		WABLog("export is a thunk, skipped: %s", symbol);
		return NO;
	}
	MSHookFunction(p, replacement, orig);
	return YES;
}

#pragma mark - Foundation / UIKit primitives

%hook NSProcessInfo
- (NSOperatingSystemVersion)operatingSystemVersion {
	if (WAB_FROM_APP()) return gFake;
	return %orig;
}
- (NSString *)operatingSystemVersionString {
	if (WAB_FROM_APP()) return [NSString stringWithFormat:@"Version %@ (Build %@)", gFakeVersion, gFakeBuild];
	return %orig;
}
- (BOOL)isOperatingSystemAtLeastVersion:(NSOperatingSystemVersion)version {
	if (WAB_FROM_APP()) return WABCompare(gFake, version) != NSOrderedAscending;
	return %orig;
}
%end

%hook UIDevice
- (NSString *)systemVersion {
	if (WAB_FROM_APP()) return gFakeVersion;
	return %orig;
}
%end

%hook NSDictionary
+ (id)dictionaryWithContentsOfFile:(NSString *)path {
	id r = %orig;
	if (r && WAB_FROM_APP() && WABIsSystemVersionDict((__bridge CFTypeRef)r)) {
		NSMutableDictionary *m = [r mutableCopy];
		m[@"ProductVersion"] = gFakeVersion;
		m[@"ProductBuildVersion"] = gFakeBuild;
		return m;
	}
	return r;
}
+ (id)dictionaryWithContentsOfURL:(NSURL *)url {
	id r = %orig;
	if (r && WAB_FROM_APP() && WABIsSystemVersionDict((__bridge CFTypeRef)r)) {
		NSMutableDictionary *m = [r mutableCopy];
		m[@"ProductVersion"] = gFakeVersion;
		m[@"ProductBuildVersion"] = gFakeBuild;
		return m;
	}
	return r;
}
%end

// The server can push an earlier expiration date (<client_expiration t=.../>); it is kept in
// preferences under this key and read back at launch. Pretend it was never stored - and do the
// same for every sibling key, because WhatsApp moves the storage between releases.
static BOOL WABIsExpirationKey(NSString *key) {
	if (![key isKindOfClass:[NSString class]] || !key.length) return NO;
	static NSString *tokens[] = {
		@"appExpiration", @"app_expiration", @"ExpirationDeviceDate", @"expirationDeviceDate",
		@"BuildExpired", @"buildExpired", @"build_expired", @"ExpiredBuild", @"expiredBuild",
		@"clientExpiration", @"client_expiration", @"ServerBuildExpire",
	};
	for (size_t i = 0; i < sizeof(tokens) / sizeof(*tokens); i++)
		if ([key rangeOfString:tokens[i]].location != NSNotFound) return YES;
	return NO;
}

%hook NSUserDefaults
- (id)objectForKey:(NSString *)key {
	if (WABIsExpirationKey(key)) {
		WABLog("prefs: objectForKey(%s) -> nil", key.UTF8String);
		return nil;
	}
	return %orig;
}
- (NSString *)stringForKey:(NSString *)key {
	if (WABIsExpirationKey(key)) return nil;
	return %orig;
}
- (NSDictionary *)dictionaryForKey:(NSString *)key {
	if (WABIsExpirationKey(key)) return nil;
	return %orig;
}
- (NSArray *)arrayForKey:(NSString *)key {
	if (WABIsExpirationKey(key)) return nil;
	return %orig;
}
- (BOOL)boolForKey:(NSString *)key {
	if (WABIsExpirationKey(key)) return NO;
	return %orig;
}
- (NSInteger)integerForKey:(NSString *)key {
	if (WABIsExpirationKey(key)) return 0;
	return %orig;
}
%end

// 1.1.5: no CFPreferencesCopyAppValue hook any more. 1.1.4 patched its entry with MSHookFunction;
// in shared-cache code that far from the tweak the hook can end up as a `brk #1` trampoline, and
// once WhatsApp's crash reporter owns the exception port the first caller dies with
// EXC_BREAKPOINT at CFPreferencesCopyAppValue+0 (seen when tapping the attachment button:
// keyboard dock -> dictation check -> AFPreferences). The expiration keys stay covered by the
// NSUserDefaults hooks, the expired-build state machine and the deprecated-platform cutoff hook.

#pragma mark - WhatsApp-specific hooks

// Looks only at method lists, so it neither messages the class nor runs +initialize.
static Method WABFindMethod(Class cls, SEL sel, Class *owner) {
	for (Class c = cls; c; c = class_getSuperclass(c)) {
		unsigned int n = 0;
		Method *list = class_copyMethodList(c, &n);
		Method found = NULL;
		for (unsigned int i = 0; i < n; i++)
			if (method_getName(list[i]) == sel) { found = list[i]; break; }
		free(list);
		if (found) { if (owner) *owner = c; return found; }
	}
	return NULL;
}

static Class WABSafeClassNamed(const char *name);

static BOOL WABSwap(const char *className, const char *selName, BOOL allowResolve, id (^make)(IMP orig, SEL sel)) {
	Class cls = WABSafeClassNamed(className);
	if (!cls) return NO;
	SEL sel = sel_registerName(selName);
	Method m = WABFindMethod(cls, sel, NULL);
	if (!m && allowResolve) m = class_getInstanceMethod(cls, sel);  // lets GPB resolve dynamic accessors
	if (!m) return NO;
	IMP orig = method_getImplementation(m);
	IMP repl = imp_implementationWithBlock(make(orig, sel));
	if (!class_addMethod(cls, sel, repl, method_getTypeEncoding(m))) method_setImplementation(m, repl);
	return YES;
}

#pragma mark - Class-agnostic sweep

// WhatsApp renames and re-homes classes between releases. A hook pinned to "WARootViewController"
// stops existing the day the method moves to another class, and nothing in the app reports it.
// Everything below matches by selector name across every loaded class instead.

#define WAB_MAX_HOOK_KEYS 512
typedef struct { Class cls; SEL sel; } WABHookKey;
static WABHookKey gHookedKeys[WAB_MAX_HOOK_KEYS];
static _Atomic int gHookedKeyCount;
static _Atomic int gHookInstallCount;

static BOOL WABClaimHook(Class cls, SEL sel) {
	int n = atomic_load(&gHookedKeyCount);
	for (int i = 0; i < n; i++)
		if (gHookedKeys[i].cls == cls && gHookedKeys[i].sel == sel) return NO;
	if (n >= WAB_MAX_HOOK_KEYS) return NO;
	gHookedKeys[n].cls = cls;
	gHookedKeys[n].sel = sel;
	atomic_store(&gHookedKeyCount, n + 1);
	atomic_fetch_add(&gHookInstallCount, 1);
	return YES;
}

static BOOL WABNameMatchesAny(const char *name, const char *const *pats, size_t n) {
	for (size_t i = 0; i < n; i++)
		if (strstr(name, pats[i])) return YES;
	return NO;
}

// Kill a method according to its own return type, so the same selector works wherever it lives.
static BOOL WABKillMethod(Class cls, Method m, BOOL shouldReturn) {
	SEL sel = method_getName(m);
	char ret[8] = {0};
	method_getReturnType(m, ret, sizeof(ret));
	IMP repl = NULL;
	if (ret[0] == 'v') {
		repl = imp_implementationWithBlock(^(id self) {});
	} else if (ret[0] == 'B') {
		repl = imp_implementationWithBlock(^BOOL(id self) { return shouldReturn; });
	} else if (ret[0] == 'c') {
		repl = imp_implementationWithBlock(^char(id self) { return shouldReturn ? 1 : 0; });
	} else {
		WABLog("skipped (return %s): -[%s %s]", ret, class_getName(cls), sel_getName(sel));
		return NO;
	}
	if (!WABClaimHook(cls, sel)) return NO;
	method_setImplementation(m, repl);
	WABLog("hook -[%s %s]", class_getName(cls), sel_getName(sel));
	return YES;
}

static const char *const kWABExpirySelectors[] = {
	"isBuildExpired", "isPrimaryBuildExpired", "setBuildExpired:", "setBuildExpiredByServer:",
	"transitionToExpiredBuildStateIfNeeded",
	"showWarningIfBuildExpiredFrom:", "showWarningIfBuildExpiredFrom:appExpirationDate:",
};

static const char *const kWABExpiryPatterns[] = {
	"BuildExpired", "buildExpired", "ExpiredBuild", "expiredBuild",
	"OSVersionCompatible", "osVersionCompatible", "OSCompatible", "osCompatible", "OsCompatible",
	"OSDeprecat", "osDeprecat", "DeprecationBanner", "deprecationBanner",
	"OSVersionSupported", "osVersionSupported", "SupportedOSVersion", "supportedOSVersion",
	"isSupportedOS", "isSupportedOs",
};

static const char *const kWABReportingClasses[] = {
	"UserAgent", "ClientPayload", "ClientInfo", "DeviceInfo", "AppInfo",
};

// Inspects one class that is already realised. See WABSweepAppImages for how classes are chosen.
static void WABSweepClass(Class cls) {
	const char *clsName = class_getName(cls);
	BOOL reportingClass = WABNameMatchesAny(clsName, kWABReportingClasses,
	                                         sizeof(kWABReportingClasses) / sizeof(*kWABReportingClasses));
	unsigned int mcount = 0;
	Method *methods = class_copyMethodList(cls, &mcount);
	if (!methods) return;
	for (unsigned int j = 0; j < mcount; j++) {
		const char *selName = sel_getName(method_getName(methods[j]));

		// Expired-build state machine, anywhere it lives.
		if (WABNameMatchesAny(selName, kWABExpirySelectors, sizeof(kWABExpirySelectors) / sizeof(*kWABExpirySelectors)) ||
		    WABNameMatchesAny(selName, kWABExpiryPatterns, sizeof(kWABExpiryPatterns) / sizeof(*kWABExpiryPatterns))) {
			WABKillMethod(cls, methods[j], NO);
			continue;
		}

		// Reporting setters: the login payload / telemetry must carry the spoofed version.
		if (reportingClass && gSpoof &&
		    (strcmp(selName, "setOsVersion:") == 0 || strcmp(selName, "setOsBuildNumber:") == 0 ||
		     strcmp(selName, "setOsVersionString:") == 0)) {
			BOOL isVersion = strcmp(selName, "setOsBuildNumber:") != 0;
			if (!WABClaimHook(cls, method_getName(methods[j]))) continue;
			IMP orig = method_getImplementation(methods[j]);
			SEL sel = method_getName(methods[j]);
			NSString *fixed = isVersion ? gFakeVersion : gFakeBuild;
			IMP repl = imp_implementationWithBlock(^(id self, id value) {
				((void (*)(id, SEL, id))orig)(self, sel, fixed);
			});
			method_setImplementation(methods[j], repl);
			WABLog("hook -[%s %s] -> %s", clsName, selName, fixed.UTF8String);
		}
	}
	free(methods);
}

// 1.1.1 still crashed (WABotox+0x81ac -> objc_getClass -> look_up_class -> Swift metadata
// initialisation -> pc=0). objc_getClass() on a name REALISES that class, and for a Swift class
// realisation runs its metadata initialiser. WhatsApp ships Swift classes that are never touched on
// an old iOS because their superclass / field types come from frameworks or symbols that only exist
// on newer iOS (weak imports resolve to NULL there). Realising one of those by name jumps to NULL.
// Doing it 2 s after launch instead of during dyld init did not change that.
//
// 1.1.2 reads each app image's __objc_classlist directly and never asks the runtime to realise a
// class it has not realised itself:
//   - an already-realised class (RW_REALIZED) is safe to inspect, Swift or not;
//   - an unrealised pure Objective-C class is safe to realise (no Swift metadata involved);
//   - an unrealised Swift class (FAST_IS_SWIFT_LEGACY / FAST_IS_SWIFT_STABLE) is skipped. Later
//     sweeps pick it up once the app has realised it on its own.
#define WAB_FAST_IS_SWIFT_MASK 0x3UL
#define WAB_FAST_DATA_MASK 0x00007ffffffffff8UL
#define WAB_RW_REALIZED (1U << 31)

typedef struct {
	uintptr_t isa, superclass, cache, mask, bits;
} WABRawClass;

static uintptr_t WABStripPtr(uintptr_t p) {
#if __has_feature(ptrauth_calls)
	return (uintptr_t)ptrauth_strip((void *)p, ptrauth_key_asda);
#else
	return p;
#endif
}

// 1 = safe to hand to the runtime, 0 = leave alone.
static int WABRawClassIsSafe(const WABRawClass *raw, int *outSwift) {
	if (!raw) return 0;
	uintptr_t bits = raw->bits;
	int isSwift = (bits & WAB_FAST_IS_SWIFT_MASK) != 0;
	if (outSwift) *outSwift = isSwift;
	uintptr_t data = WABStripPtr(bits) & WAB_FAST_DATA_MASK;
	if (!data) return 0;
	uint32_t flags = *(const volatile uint32_t *)data;
	if (flags & WAB_RW_REALIZED) return 1;   // the runtime already did it; nothing will be initialised
	return isSwift ? 0 : 1;
}

static const WABRawClass *const *WABClassListForImage(const struct mach_header *mh, size_t *count) {
	unsigned long size = 0;
	const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
	uint8_t *p = getsectiondata(mh64, "__DATA_CONST", "__objc_classlist", &size);
	if (!p) p = getsectiondata(mh64, "__DATA", "__objc_classlist", &size);
	if (!p) p = getsectiondata(mh64, "__DATA_DIRTY", "__objc_classlist", &size);
	*count = p ? size / sizeof(void *) : 0;
	return (const WABRawClass *const *)p;
}

// Returns the class only when it is realised (or was safely realised here), otherwise Nil.
// Never realises a Swift class.
static Class WABUsableClass(const WABRawClass *raw, int *outSwift) {
	if (!WABRawClassIsSafe(raw, outSwift)) return Nil;
	uintptr_t data = WABStripPtr(raw->bits) & WAB_FAST_DATA_MASK;
	uint32_t flags = *(const volatile uint32_t *)data;
	if (flags & WAB_RW_REALIZED) return (__bridge Class)(void *)raw;
	// Unrealised plain Objective-C class: class_getName / class_copyMethodList need it realised.
	// Realising Objective-C runs no Swift metadata code and no +initialize.
	const char *name = (const char *)WABStripPtr(*(const uintptr_t *)(data + 24));
	if (!name) return Nil;
	Class cls = objc_getClass(name);
	return ((__bridge void *)cls == (void *)raw) ? cls : Nil;
}

static void WABSweepAppImages(void) {
	if (!gBundleDirLen) return;
	uint32_t images = _dyld_image_count();
	int swept = 0, objcClasses = 0, swiftSeen = 0, swiftSkipped = 0;
	for (uint32_t i = 0; i < images; i++) {
		const char *path = _dyld_get_image_name(i);
		const struct mach_header *mh = _dyld_get_image_header(i);
		if (!path || !mh) continue;
		const char *norm = WABNormPath(path);
		if (strncmp(norm, gBundleDir, gBundleDirLen) != 0 || norm[gBundleDirLen] != '/') continue;
		size_t count = 0;
		const WABRawClass *const *list = WABClassListForImage(mh, &count);
		for (size_t k = 0; k < count; k++) {
			const WABRawClass *raw = (const WABRawClass *)WABStripPtr((uintptr_t)list[k]);
			if (!raw) continue;
			int isSwift = 0;
			Class cls = WABUsableClass(raw, &isSwift);
			if (isSwift) swiftSeen++;
			if (!cls) { if (isSwift) swiftSkipped++; continue; }
			if (!isSwift) objcClasses++;
			WABSweepClass(cls);
		}
		swept++;
	}
	WABLog("image sweep: %d images, %d objc classes, %d swift (%d unrealised skipped), %d hooks installed",
	       swept, objcClasses, swiftSeen, swiftSkipped, atomic_load(&gHookInstallCount));
}

// The explicit hooks below name their classes. Resolve those names through the same classlist
// instead of objc_getClass(), so a name that happens to be an unrealised Swift class is skipped
// rather than initialised.
static Class WABSafeClassNamed(const char *name) {
	// Classes outside the app bundle (UIKit, WebKit) are system Objective-C classes.
	if (strncmp(name, "UI", 2) == 0 || strncmp(name, "WK", 2) == 0 || strncmp(name, "NS", 2) == 0)
		return objc_getClass(name);
	if (!gBundleDirLen) return Nil;
	uint32_t images = _dyld_image_count();
	for (uint32_t i = 0; i < images; i++) {
		const char *path = _dyld_get_image_name(i);
		const struct mach_header *mh = _dyld_get_image_header(i);
		if (!path || !mh) continue;
		const char *norm = WABNormPath(path);
		if (strncmp(norm, gBundleDir, gBundleDirLen) != 0 || norm[gBundleDirLen] != '/') continue;
		size_t count = 0;
		const WABRawClass *const *list = WABClassListForImage(mh, &count);
		for (size_t k = 0; k < count; k++) {
			const WABRawClass *raw = (const WABRawClass *)WABStripPtr((uintptr_t)list[k]);
			if (!raw) continue;
			uintptr_t data = WABStripPtr(raw->bits) & WAB_FAST_DATA_MASK;
			if (!data) continue;
			uint32_t flags = *(const volatile uint32_t *)data;
			const char *clsName = NULL;
			if (flags & WAB_RW_REALIZED) {
				clsName = class_getName((__bridge Class)(void *)raw);
			} else {
				// class_ro_t: flags, instanceStart, instanceSize, reserved, ivarLayout, name
				clsName = (const char *)WABStripPtr(*(const uintptr_t *)(data + 24));
			}
			if (!clsName || strcmp(clsName, name) != 0) continue;
			Class usable = WABUsableClass(raw, NULL);
			if (!usable) WABLog("explicit hook skipped (unrealised swift class): %s", name);
			return usable;
		}
	}
	return Nil;
}

static void WABInstallExpiryHooks(void) {
	id (^returnNO)(IMP, SEL) = ^id(IMP orig, SEL sel) { return ^BOOL(id self) { return NO; }; };
	id (^noop0)(IMP, SEL) = ^id(IMP orig, SEL sel) { return ^(id self) {}; };
	id (^noop1)(IMP, SEL) = ^id(IMP orig, SEL sel) { return ^(id self, id a) {}; };
	id (^noop2)(IMP, SEL) = ^id(IMP orig, SEL sel) { return ^(id self, id a, id b) {}; };

	// The flag: set at launch when now > expiration date, or on login failure code 405.
	WABSwap("WARootViewControllerInitializationManager", "isBuildExpired", NO, returnNO);
	WABSwap("WARootViewControllerInitializationManager", "setBuildExpiredByServer", NO, noop0);
	WABSwap("WARootViewController", "isBuildExpired", NO, returnNO);
	WABSwap("WhatsAppAppDelegate", "isBuildExpired", NO, returnNO);
	WABSwap("WhatsAppAppDelegate", "setBuildExpiredByServer", NO, noop0);

	// The lockout screen: root state 12 -> WAExpiredBuildViewController.
	WABSwap("WARootViewController", "transitionToExpiredBuildStateIfNeeded", NO, noop0);
	WABSwap("WARootViewController", "transitionToState:", NO, ^id(IMP orig, SEL sel) {
		return ^(id self, NSInteger state) {
			if (state == 12) return;
			((void (*)(id, SEL, NSInteger))orig)(self, sel, state);
		};
	});
	WABSwap("WARootViewController", "transitionToState:onLogoutTransitionCompletion:", NO, ^id(IMP orig, SEL sel) {
		return ^(id self, NSInteger state, id completion) {
			if (state == 12) return;
			((void (*)(id, SEL, NSInteger, id))orig)(self, sel, state, completion);
		};
	});

	// Nags: "N days to expiration" warning and the OS deprecation banner.
	WABSwap("WARootViewController", "showWarningIfBuildExpiredFrom:", NO, noop1);
	WABSwap("WARootViewController", "showWarningIfBuildExpiredFrom:appExpirationDate:", NO, noop2);
	WABSwap("WADeprecationBanner", "isEligible", NO, returnNO);

}

#pragma mark - Alert suppression

// Last line of defence: the deprecation nag is a normal UIAlertController. If the state machine
// above did not stop it (server-pushed text, new gate), drop it here and record the exact text.
static BOOL WABStringLooksDeprecated(NSString *s) {
	if (![s isKindOfClass:[NSString class]] || !s.length) return NO;
	static NSString *tokens[] = {
		@"停止支持", @"不再支持", @"最新版本的 iOS", @"最新版本的iOS",
		@"no longer support", @"update to the latest version of ios", @"requires a newer version of ios",
		@"is no longer supported",
	};
	for (size_t i = 0; i < sizeof(tokens) / sizeof(*tokens); i++)
		if ([s rangeOfString:tokens[i] options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
	return NO;
}

static BOOL WABIsExpirationUI(id vc) {
	if (!vc) return NO;
	NSString *name = NSStringFromClass([vc class]);
	if ([name rangeOfString:@"Expired" options:NSCaseInsensitiveSearch].location != NSNotFound ||
	    [name rangeOfString:@"Deprecat" options:NSCaseInsensitiveSearch].location != NSNotFound)
		return YES;
	Class alertClass = objc_getClass("UIAlertController");
	if (!alertClass || ![vc isKindOfClass:alertClass]) return NO;
	NSString *title = nil, *message = nil;
	@try {
		title = [vc valueForKey:@"title"];
		message = [vc valueForKey:@"message"];
	} @catch (id ex) {}
	return WABStringLooksDeprecated(title) || WABStringLooksDeprecated(message);
}

static void WABInstallAlertHooks(void) {
	static BOOL done;
	if (done) return;
	done = YES;
	WABSwap("UIViewController", "presentViewController:animated:completion:", NO, ^id(IMP orig, SEL sel) {
		return ^(id self, id vc, BOOL animated, id completion) {
			if (WABIsExpirationUI(vc)) {
				gSuppressedAlerts++;
				NSString *title = nil, *message = nil;
				@try { title = [vc valueForKey:@"title"]; message = [vc valueForKey:@"message"]; } @catch (id ex) {}
				const char *titleC = [title isKindOfClass:[NSString class]] ? title.UTF8String : "";
				const char *messageC = [message isKindOfClass:[NSString class]] ? message.UTF8String : "";
				WABLog("suppressed expiration UI #%d: %s | %s | %s", gSuppressedAlerts,
				       NSStringFromClass([vc class]).UTF8String, titleC ?: "", messageC ?: "");
				if (completion) ((void (^)(void))completion)();
				return;
			}
			((void (*)(id, SEL, id, BOOL, id))orig)(self, sel, vc, animated, completion);
		};
	});
	WABLog("alert hooks installed");
}

#pragma mark - Chat input bar recovery

static char gWABSeenInputAccessoriesKey;
static char gWABSeenInputAccessoryOwnerKey;
static char gWABInputAccessoryCandidateKey;
static char gWABInputAccessoryWindowSeenKey;

static BOOL WABIsChatInputResponder(id object) {
	@try {
		if (!object || ![object respondsToSelector:@selector(becomeFirstResponder)] ||
		    ![object respondsToSelector:@selector(conformsToProtocol:)]) return NO;
		if ([object isKindOfClass:[UITextField class]] || [object isKindOfClass:[UITextView class]]) return YES;
		return [object conformsToProtocol:@protocol(UIKeyInput)];
	} @catch (id ex) { return NO; }
}

static CGFloat WABInputAccessoryHeight(UIView *accessory) {
	@try {
		if (!accessory || ![accessory respondsToSelector:@selector(bounds)] ||
		    ![accessory respondsToSelector:@selector(frame)]) return 0;
		CGFloat height = MAX(accessory.bounds.size.height, accessory.frame.size.height);
		if ([accessory respondsToSelector:@selector(intrinsicContentSize)])
			height = MAX(height, accessory.intrinsicContentSize.height);
		return height >= 30.0 && height <= 120.0 ? height : 0;
	} @catch (id ex) { return 0; }
}

static BOOL WABAccessoryWasMounted(id owner, UIView *accessory) {
	@try {
		if (!owner || !accessory || ![owner respondsToSelector:@selector(class)]) return NO;
		id mounted = objc_getAssociatedObject(accessory, &gWABInputAccessoryWindowSeenKey);
		if ([mounted respondsToSelector:@selector(boolValue)] && [mounted boolValue]) return YES;
		id ownerSeen = objc_getAssociatedObject(owner, &gWABSeenInputAccessoryOwnerKey);
		if ([ownerSeen respondsToSelector:@selector(boolValue)] && [ownerSeen boolValue]) return YES;
		NSHashTable *accessories = objc_getAssociatedObject(owner, &gWABSeenInputAccessoriesKey);
		return [accessories isKindOfClass:[NSHashTable class]] && [accessories containsObject:accessory];
	} @catch (id ex) { return NO; }
}

static void WABRememberMountedAccessory(id owner, UIView *accessory) {
	@try {
		if (!owner || !accessory || ![owner respondsToSelector:@selector(class)]) return;
		objc_setAssociatedObject(accessory, &gWABInputAccessoryWindowSeenKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
		objc_setAssociatedObject(owner, &gWABSeenInputAccessoryOwnerKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
		NSHashTable *accessories = objc_getAssociatedObject(owner, &gWABSeenInputAccessoriesKey);
		if (![accessories isKindOfClass:[NSHashTable class]]) {
			accessories = [NSHashTable weakObjectsHashTable];
			objc_setAssociatedObject(owner, &gWABSeenInputAccessoriesKey, accessories, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
		}
		[accessories addObject:accessory];
	} @catch (id ex) {}
}

static void WABRememberVisibleInputAccessoryWindow(UIView *view) {
	@try {
		id candidate = objc_getAssociatedObject(view, &gWABInputAccessoryCandidateKey);
		if (![candidate respondsToSelector:@selector(boolValue)] || ![candidate boolValue] ||
		    !view.window || view.hidden || view.alpha <= 0.01 || WABInputAccessoryHeight(view) == 0) return;
		objc_setAssociatedObject(view, &gWABInputAccessoryWindowSeenKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
		WABLog("chat input accessory mounted: class=%s height=%.1f", NSStringFromClass([view class]).UTF8String ?: "?",
		       WABInputAccessoryHeight(view));
	} @catch (id ex) {}
}

static id WABObserveInputAccessory(id owner, IMP orig, SEL sel) {
	@try {
		if (!orig || !owner) return nil;
		id accessory = ((id (*)(id, SEL))orig)(owner, sel);
		if ([accessory isKindOfClass:[UIView class]] && WABInputAccessoryHeight(accessory) > 0)
			objc_setAssociatedObject(accessory, &gWABInputAccessoryCandidateKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
		return accessory;
	} @catch (id ex) { return nil; }
}

static BOOL WABControllerIsVisibleInContainerHierarchy(id controller) {
	@try {
		id current = controller;
		while ([current respondsToSelector:@selector(parentViewController)]) {
			id parent = [current parentViewController];
			if (!parent) break;
			if ([parent isKindOfClass:[UINavigationController class]] &&
			    [parent respondsToSelector:@selector(visibleViewController)] && [parent visibleViewController] != current)
				return NO;
			if ([parent isKindOfClass:[UITabBarController class]] &&
			    [parent respondsToSelector:@selector(selectedViewController)] && [parent selectedViewController] != current)
				return NO;
			current = parent;
		}
		return YES;
	} @catch (id ex) { return NO; }
}

static UIView *WABFindInputFirstResponder(UIView *view, NSUInteger depth) {
	@try {
		if (!view || depth > 64) return nil;
		if ([view respondsToSelector:@selector(isFirstResponder)] && [view isFirstResponder] &&
		    WABIsChatInputResponder(view)) return view;
		if (![view respondsToSelector:@selector(subviews)]) return nil;
		for (UIView *subview in view.subviews) {
			UIView *responder = WABFindInputFirstResponder(subview, depth + 1);
			if (responder) return responder;
		}
	} @catch (id ex) {}
	return nil;
}

static void WABCollectVisibleInputResponders(UIView *view, UIWindow *window, NSMutableArray *responders, NSUInteger depth) {
	@try {
		if (!view || !window || depth > 64 || view.hidden || view.alpha <= 0.01 || view.window != window) return;
		if (WABIsChatInputResponder(view)) [responders addObject:view];
		if (![view respondsToSelector:@selector(subviews)]) return;
		for (UIView *subview in view.subviews)
			WABCollectVisibleInputResponders(subview, window, responders, depth + 1);
	} @catch (id ex) {}
}

static void WABReloadResponder(id responder, NSString *action, const char *controllerName) {
	@try {
		if (!responder || ![responder respondsToSelector:@selector(reloadInputViews)]) return;
		[responder reloadInputViews];
		WABLog("chat input recovery: vc=%s responder=%s action=%s",
		       controllerName ?: "?", NSStringFromClass([responder class]).UTF8String ?: "?", action.UTF8String ?: "?");
	} @catch (id ex) {}
}

static void WABInspectInputAccessoryOwner(id owner, UIWindow *window, NSMutableArray *recoveryOwners,
	                                      const char *controllerName) {
	@try {
		if (!owner || ![owner respondsToSelector:@selector(inputAccessoryView)]) return;
		id candidate = [owner inputAccessoryView];
		if (![candidate isKindOfClass:[UIView class]]) return;
		UIView *accessory = candidate;
		CGFloat height = WABInputAccessoryHeight(accessory);
		if (height == 0) return;
		objc_setAssociatedObject(accessory, &gWABInputAccessoryCandidateKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

		UIView *superview = [accessory respondsToSelector:@selector(superview)] ? accessory.superview : nil;
		UIWindow *accessoryWindow = [accessory respondsToSelector:@selector(window)] ? accessory.window : nil;
		BOOL mounted = superview != nil && accessoryWindow != nil;
		BOOL seen = WABAccessoryWasMounted(owner, accessory);
		BOOL hidden = [accessory respondsToSelector:@selector(isHidden)] && accessory.hidden;
		CGFloat alpha = [accessory respondsToSelector:@selector(alpha)] ? accessory.alpha : 1.0;
		if (mounted && !seen) {
			if (!hidden && alpha > 0.01) WABRememberMountedAccessory(owner, accessory);
			WABLog("chat input observed: vc=%s owner=%s accessory=%s height=%.1f superview_nil=0 window_nil=0 hidden=%d alpha=%.2f action=%s",
			       controllerName ?: "?", NSStringFromClass([owner class]).UTF8String ?: "?",
			       NSStringFromClass([accessory class]).UTF8String ?: "?", height, hidden, alpha,
			       (!hidden && alpha > 0.01) ? "record_visible" : "skip_unseen");
			return;
		}
		if (mounted && !hidden && alpha > 0.01) WABRememberMountedAccessory(owner, accessory);
		if (!seen) {
			WABLog("chat input candidate: vc=%s owner=%s accessory=%s height=%.1f superview_nil=%d window_nil=%d action=skip_unseen",
			       controllerName ?: "?", NSStringFromClass([owner class]).UTF8String ?: "?",
			       NSStringFromClass([accessory class]).UTF8String ?: "?", height, superview == nil, accessoryWindow == nil);
			return;
		}

		BOOL needsRecovery = !mounted || hidden || alpha < 0.99;
		WABLog("chat input candidate: vc=%s owner=%s accessory=%s height=%.1f superview_nil=%d window_nil=%d hidden=%d alpha=%.2f action=%s",
		       controllerName ?: "?", NSStringFromClass([owner class]).UTF8String ?: "?",
		       NSStringFromClass([accessory class]).UTF8String ?: "?", height, superview == nil,
		       accessoryWindow == nil, hidden, alpha, needsRecovery ? "recover" : "none");
		if (!needsRecovery || !window) return;

		if ([accessory respondsToSelector:@selector(setHidden:)]) accessory.hidden = NO;
		if (alpha < 0.99 && [accessory respondsToSelector:@selector(setAlpha:)]) accessory.alpha = 1.0;
		if (![recoveryOwners containsObject:owner]) [recoveryOwners addObject:owner];
	} @catch (id ex) {}
}

static void WABInspectInputAccessoryViews(UIView *view, UIWindow *window, NSMutableArray *recoveryOwners,
	                                      const char *controllerName, NSUInteger depth) {
	@try {
		if (!view || depth > 64) return;
		WABInspectInputAccessoryOwner(view, window, recoveryOwners, controllerName);
		if (![view respondsToSelector:@selector(subviews)]) return;
		for (UIView *subview in view.subviews)
			WABInspectInputAccessoryViews(subview, window, recoveryOwners, controllerName, depth + 1);
	} @catch (id ex) {}
}

static void WABRestoreInputAccessoriesInController(id controller, NSUInteger depth) {
	@try {
		if (!controller || depth > 16 || ![controller respondsToSelector:@selector(class)] ||
		    ![controller respondsToSelector:@selector(view)]) return;
		NSString *className = NSStringFromClass([controller class]);
		const char *controllerName = className.UTF8String ?: "?";
		BOOL dismissing = ([controller respondsToSelector:@selector(isBeingDismissed)] && [controller isBeingDismissed]) ||
		                  ([controller respondsToSelector:@selector(isMovingFromParentViewController)] &&
		                   [controller isMovingFromParentViewController]);
		UIView *view = [controller view];
		UIWindow *window = [view respondsToSelector:@selector(window)] ? view.window : nil;
		BOOL covered = [controller respondsToSelector:@selector(presentedViewController)] &&
		               [controller presentedViewController] != nil;
		BOOL viewVisible = window && !view.hidden && view.alpha > 0.01 && WABControllerIsVisibleInContainerHierarchy(controller);
		NSMutableArray *recoveryOwners = [NSMutableArray array];

		if (!dismissing) {
			WABInspectInputAccessoryOwner(controller, window, recoveryOwners, controllerName);
			WABInspectInputAccessoryViews(view, window, recoveryOwners, controllerName, 0);
		}

		if (viewVisible && !dismissing && !covered && recoveryOwners.count) {
			UIView *firstResponder = WABFindInputFirstResponder(view, 0);
			if (firstResponder) WABReloadResponder(firstResponder, @"reload_current_input", controllerName);
			for (id owner in recoveryOwners) {
				if ([owner respondsToSelector:@selector(isFirstResponder)] && [owner isFirstResponder]) {
					WABReloadResponder(owner, @"reload_owner", controllerName);
					continue;
				}
				if (firstResponder && owner != firstResponder) continue;
				if ([owner respondsToSelector:@selector(becomeFirstResponder)] &&
				    [owner respondsToSelector:@selector(reloadInputViews)] && [owner becomeFirstResponder]) {
					WABReloadResponder(owner, @"become_owner_and_reload", controllerName);
					firstResponder = [owner isKindOfClass:[UIView class]] ? owner : firstResponder;
				}
			}
			if (!firstResponder) {
				NSMutableArray *responders = [NSMutableArray array];
				WABCollectVisibleInputResponders(view, window, responders, 0);
				for (id responder in responders) {
					if ([responder respondsToSelector:@selector(becomeFirstResponder)] &&
					    [responder respondsToSelector:@selector(reloadInputViews)] && [responder becomeFirstResponder]) {
						WABReloadResponder(responder, @"become_input_and_reload", controllerName);
						firstResponder = responder;
						break;
					}
				}
			}
			if (!firstResponder && [controller respondsToSelector:@selector(becomeFirstResponder)] &&
			    [controller respondsToSelector:@selector(reloadInputViews)] && [controller becomeFirstResponder])
				WABReloadResponder(controller, @"become_controller_and_reload", controllerName);
		}

		if ([controller respondsToSelector:@selector(childViewControllers)])
			for (id child in [controller childViewControllers])
				WABRestoreInputAccessoriesInController(child, depth + 1);
	} @catch (id ex) {}
}

static void WABRestoreChatInputAccessoryView(id controller) {
	@try { WABRestoreInputAccessoriesInController(controller, 0); }
	@catch (id ex) {}
}

static void WABScheduleChatInputAccessoryRecovery(id controller) {
	@try {
		const NSTimeInterval delays[] = {0.0, 0.1, 0.3, 0.6};
		for (NSUInteger i = 0; i < sizeof(delays) / sizeof(*delays); i++) {
			int64_t delta = (int64_t)(delays[i] * NSEC_PER_SEC);
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delta), dispatch_get_main_queue(), ^{
				@try { WABRestoreChatInputAccessoryView(controller); }
				@catch (id ex) {}
			});
		}
	} @catch (id ex) {}
}

static void WABInstallChatInputBarHooks(void) {
	static BOOL done;
	if (done) return;
	done = YES;
	BOOL inputAccessory = WABSwap("UIResponder", "inputAccessoryView", NO, ^id(IMP orig, SEL sel) {
		return ^id(id self) { return WABObserveInputAccessory(self, orig, sel); };
	});
	BOOL controllerAccessory = WABSwap("UIViewController", "inputAccessoryView", NO, ^id(IMP orig, SEL sel) {
		return ^id(id self) { return WABObserveInputAccessory(self, orig, sel); };
	});
	BOOL didMoveToWindow = WABSwap("UIView", "didMoveToWindow", NO, ^id(IMP orig, SEL sel) {
		return ^(id self) {
			@try {
				if (orig) ((void (*)(id, SEL))orig)(self, sel);
				if ([self isKindOfClass:[UIView class]]) WABRememberVisibleInputAccessoryWindow(self);
			} @catch (id ex) {}
		};
	});
	BOOL willAppear = WABSwap("UIViewController", "viewWillAppear:", NO, ^id(IMP orig, SEL sel) {
		return ^(id self, BOOL animated) {
			@try {
				if (orig) ((void (*)(id, SEL, BOOL))orig)(self, sel, animated);
				WABScheduleChatInputAccessoryRecovery(self);
			} @catch (id ex) {}
		};
	});
	BOOL didAppear = WABSwap("UIViewController", "viewDidAppear:", NO, ^id(IMP orig, SEL sel) {
		return ^(id self, BOOL animated) {
			@try {
				if (orig) ((void (*)(id, SEL, BOOL))orig)(self, sel, animated);
				WABScheduleChatInputAccessoryRecovery(self);
			} @catch (id ex) {}
		};
	});
	WABLog("chat input bar hooks installed: inputAccessoryView=%d controllerAccessory=%d didMoveToWindow=%d viewWillAppear=%d viewDidAppear=%d",
	       inputAccessory, controllerAccessory, didMoveToWindow, willAppear, didAppear);
}

#pragma mark - Deprecated-platform cutoff (the real gate)

// Empirically established on WhatsApp 26.46.74 / iOS 15.1.1:
//   WAIsAfterDeprecatedPlatformCutoffDate() returned 1 on a device whose clock is past
//   WADeprecatedPlatformCutOffDate() = 817754400 (CFAbsoluteTime) = 2026-11-30 18:00 UTC.
// Forcing it to 0 removed the "you cannot send messages, WhatsApp no longer supports your
// phone" footer immediately, while sending had already been working. It is a DATE gate, not an
// OS-version gate - which is why spoofing the reported OS version never helped.
//
// Neither symbol is in the export trie (dlsym fails), so the address is resolved from the
// image's LC_SYMTAB by name. That survives Meta renaming classes and keeps working after
// updates as long as the symbol exists.
static int (*orig_WAIsAfterDeprecatedPlatformCutoffDate)(void);
static int hook_WAIsAfterDeprecatedPlatformCutoffDate(void) {
	int real = orig_WAIsAfterDeprecatedPlatformCutoffDate ? orig_WAIsAfterDeprecatedPlatformCutoffDate() : 1;
	static _Atomic int logged;
	if (atomic_fetch_add(&logged, 1) < 5)
		WABLog("deprecated-platform cutoff: original=%d -> 0", real);
	return 0;
}

// Returns the runtime address of `symName` defined in an image whose path ends with `imageSuffix`.
// symoff/stroff are FILE offsets into __LINKEDIT, so they are translated through __LINKEDIT's
// vmaddr/fileoff (not added to the header: that only works when __DATA has no zero-fill gap).
static void *WABFindSymbolInImage(const char *imageSuffix, const char *symName) {
	size_t suffixLen = strlen(imageSuffix);
	for (uint32_t i = 0; i < _dyld_image_count(); i++) {
		const char *path = _dyld_get_image_name(i);
		if (!path) continue;
		size_t len = strlen(path);
		if (len < suffixLen || strcmp(path + len - suffixLen, imageSuffix) != 0) continue;
		const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
		if (!mh || mh->magic != MH_MAGIC_64) continue;
		intptr_t slide = _dyld_get_image_vmaddr_slide(i);

		const struct symtab_command *symtab = NULL;
		const struct segment_command_64 *linkedit = NULL;
		const struct load_command *lc = (const struct load_command *)(mh + 1);
		for (uint32_t c = 0; c < mh->ncmds; c++,
		     lc = (const struct load_command *)((const char *)lc + lc->cmdsize)) {
			if (lc->cmd == LC_SYMTAB) symtab = (const struct symtab_command *)lc;
			else if (lc->cmd == LC_SEGMENT_64 &&
			         strcmp(((const struct segment_command_64 *)lc)->segname, SEG_LINKEDIT) == 0)
				linkedit = (const struct segment_command_64 *)lc;
		}
		if (!symtab || !linkedit || !symtab->nsyms) continue;

		uintptr_t base = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
		const struct nlist_64 *syms = (const struct nlist_64 *)(base + symtab->symoff);
		const char *strs = (const char *)(base + symtab->stroff);
		for (uint32_t s = 0; s < symtab->nsyms; s++) {
			uint32_t strx = syms[s].n_un.n_strx;
			if (!strx || strx >= symtab->strsize) continue;
			if ((syms[s].n_type & N_STAB) || (syms[s].n_type & N_TYPE) != N_SECT) continue;
			if (strcmp(strs + strx, symName) != 0) continue;
			return (void *)(syms[s].n_value + slide);
		}
	}
	return NULL;
}

static BOOL WABTryInstallDeprecatedPlatformHook(void) {
	static _Atomic int installed;
	if (atomic_load(&installed)) return YES;
	const char *image = "/SharedModules.framework/SharedModules";
	void *p = WABFindSymbolInImage(image, "_WAIsAfterDeprecatedPlatformCutoffDate");
	if (!p) return NO;
	if (atomic_exchange(&installed, 1)) return YES;
	MSHookFunction(p, (void *)hook_WAIsAfterDeprecatedPlatformCutoffDate,
	               (void **)&orig_WAIsAfterDeprecatedPlatformCutoffDate);
	WABLog("cutoff hook installed at %p", p);
	return YES;
}

static void WABInstallDeprecatedPlatformHook(void) {
	if (WABTryInstallDeprecatedPlatformHook()) return;
	// SharedModules is normally linked at launch; retry once the app is running in case it is late.
	dispatch_async(dispatch_get_main_queue(), ^{
		if (!WABTryInstallDeprecatedPlatformHook())
			WABLog("cutoff symbol not found in SharedModules");
	});
}

#pragma mark - Jailbreak reporting

static long hook_ReturnZero(long a, long b, long c, long d, long e, long f, long g, long h) { return 0; }
static WABGenericFn orig_METADeviceAppearsJailbroken;
static WABGenericFn orig_WAJailbreakFastCheck;

static char WABReturnType(const char *className, const char *selName) {
	Class cls = WABSafeClassNamed(className);
	Method m = cls ? WABFindMethod(cls, sel_registerName(selName), NULL) : NULL;
	if (!m) return 0;
	char buf[8] = {0};
	method_getReturnType(m, buf, sizeof(buf));
	return buf[0];
}

static void WABInstallJailbreakHooks(void) {
	id (^returnNO)(IMP, SEL) = ^id(IMP orig, SEL sel) { return ^BOOL(id self) { return NO; }; };

	// Daily telemetry flag (a double in this build).
	if (WABReturnType("WamEventDaily", "iphone_jailbroken") == 'd')
		WABSwap("WamEventDaily", "iphone_jailbroken", NO, ^id(IMP orig, SEL sel) { return ^double(id self) { return 0; }; });
	Class daily = WABSafeClassNamed("WamEventDaily");
	Method setter = daily ? WABFindMethod(daily, sel_registerName("setIphone_jailbroken:"), NULL) : NULL;
	if (setter) {
		char *arg = method_copyArgumentType(setter, 2);
		if (arg && arg[0] == 'd')
			WABSwap("WamEventDaily", "setIphone_jailbroken:", NO, ^id(IMP orig, SEL sel) {
				return ^(id self, double v) { ((void (*)(id, SEL, double))orig)(self, sel, 0); };
			});
		free(arg);
	}

	// Log uploads, and the switch that gates the "jailbroken device not supported" alert.
	WABSwap("WALogUploaderContextDependencies", "isDeviceJailbroken", NO, returnNO);
	if (WABReturnType("WAABProperties", "wa_ios_jailbreak_detection_enabled") == 'B')
		WABSwap("WAABProperties", "wa_ios_jailbreak_detection_enabled", NO, returnNO);

	// Meta analytics check.
	WABHookExport("METADeviceAppearsJailbroken", (void *)hook_ReturnZero, (void **)&orig_METADeviceAppearsJailbroken);
	// WhatsApp's own check. WAGetIsDeviceJailbroken is a branch thunk to this disguised export, which
	// returns a flag cached from opendir("/bin"). Hook the real function, never the thunk.
	WABHookExport("WADeferredCheckMethodExistsInClassFastCheck", (void *)hook_ReturnZero, (void **)&orig_WAJailbreakFastCheck);
}

static void WABInstallReportingHooks(BOOL allowResolve) {
	id (^setVersion)(IMP, SEL) = ^id(IMP orig, SEL sel) {
		return ^(id self, id value) {
			((void (*)(id, SEL, id))orig)(self, sel, gFakeVersion);
		};
	};
	id (^setBuild)(IMP, SEL) = ^id(IMP orig, SEL sel) {
		return ^(id self, id value) {
			((void (*)(id, SEL, id))orig)(self, sel, gFakeBuild);
		};
	};
	static BOOL done[3];
	// Login payload (XMPP ClientPayload.UserAgent).
	if (!done[0]) done[0] = WABSwap("WAPBClientPayload_UserAgent", "setOsVersion:", allowResolve, setVersion);
	if (!done[1]) done[1] = WABSwap("WAPBClientPayload_UserAgent", "setOsBuildNumber:", allowResolve, setBuild);
	// Daily telemetry event.
	if (!done[2]) done[2] = WABSwap("WamEventDaily", "setOs_build_number:", allowResolve, setBuild);
}

#pragma mark - In-app browser user agent

// WKWebView's default user agent is produced by WebKit (system code), so the caller-filtered
// primitives never see it. Give every web view an explicit user agent with the reported version,
// and rewrite any the app sets itself.
static NSString *WABFixUserAgent(NSString *ua) {
	if (!gSpoof || ![ua isKindOfClass:[NSString class]] || !ua.length) return ua;
	NSString *out = [ua stringByReplacingOccurrencesOfString:[@"OS " stringByAppendingString:gRealUnderscored]
	                                              withString:[@"OS " stringByAppendingString:gFakeUnderscored]];
	out = [out stringByReplacingOccurrencesOfString:[@"OS " stringByAppendingString:gRealDotted]
	                                     withString:[@"OS " stringByAppendingString:gFakeVersion]];
	return out;
}

static NSString *WABDefaultWebUserAgent(id configuration) {
	NSString *app = nil;
	@try { app = [configuration valueForKey:@"applicationNameForUserAgent"]; } @catch (id ex) {}
	if (![app isKindOfClass:[NSString class]] || !app.length) app = @"Mobile/15E148";
	BOOL pad = UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPad;
	return [NSString stringWithFormat:@"Mozilla/5.0 (%@ %@ like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) %@",
	                                  pad ? @"iPad; CPU OS" : @"iPhone; CPU iPhone OS", gFakeUnderscored, app];
}

static void WABApplyWebUserAgent(id webView, id configuration) {
	if (!webView || !gSpoof) return;
	@try {
		NSString *current = [webView valueForKey:@"customUserAgent"];
		if (![current isKindOfClass:[NSString class]] || !current.length)
			[webView setValue:WABDefaultWebUserAgent(configuration) forKey:@"customUserAgent"];
	} @catch (id ex) {}
}

static void WABInstallWebViewHooks(void) {
	static BOOL done[3];
	if (!done[0]) done[0] = WABSwap("WKWebView", "initWithFrame:configuration:", NO, ^id(IMP orig, SEL sel) {
		return ^id(id self, CGRect frame, id configuration) {
			id view = ((id (*)(id, SEL, CGRect, id))orig)(self, sel, frame, configuration);
			WABApplyWebUserAgent(view, configuration);
			return view;
		};
	});
	if (!done[1]) done[1] = WABSwap("WKWebView", "initWithCoder:", NO, ^id(IMP orig, SEL sel) {
		return ^id(id self, id coder) {
			id view = ((id (*)(id, SEL, id))orig)(self, sel, coder);
			id configuration = nil;
			@try { configuration = [view valueForKey:@"configuration"]; } @catch (id ex) {}
			WABApplyWebUserAgent(view, configuration);
			return view;
		};
	});
	if (!done[2]) done[2] = WABSwap("WKWebView", "setCustomUserAgent:", NO, ^id(IMP orig, SEL sel) {
		return ^(id self, NSString *ua) {
			NSString *fixed = ua;
			if (gSpoof) {
				if ([ua isKindOfClass:[NSString class]] && ua.length) {
					fixed = WABFixUserAgent(ua);
				} else {
					id configuration = nil;
					@try { configuration = [self valueForKey:@"configuration"]; } @catch (id ex) {}
					fixed = WABDefaultWebUserAgent(configuration);  // "reset to default" must not bring the real one back
				}
			}
			((void (*)(id, SEL, id))orig)(self, sel, fixed);
		};
	});
}

#pragma mark - Init

static void WABLoadConfig(void) {
	NSString *version = @WAB_VERSION, *build = @WAB_BUILD, *darwin = @WAB_DARWIN, *cfnetwork = @WAB_CFNETWORK;

	NSArray<NSString *> *parts = [version componentsSeparatedByString:@"."];
	gFake.majorVersion = parts.count > 0 ? parts[0].integerValue : 0;
	gFake.minorVersion = parts.count > 1 ? parts[1].integerValue : 0;
	gFake.patchVersion = parts.count > 2 ? parts[2].integerValue : 0;
	gFakeVersion = version;
	gFakeBuild = build;
	gFakeCFNetworkVersion = cfnetwork.length ? (CFStringRef)CFBridgingRetain([cfnetwork copy]) : NULL;
	strlcpy(gFakeBuildC, build.UTF8String, sizeof(gFakeBuildC));
	strlcpy(gFakeDarwinC, darwin.UTF8String, sizeof(gFakeDarwinC));

	// Only ever raise the version; on a newer real OS leave reporting alone.
	NSOperatingSystemVersion real = [[NSProcessInfo processInfo] operatingSystemVersion];
	gSpoof = gFake.majorVersion > 0 && WABCompare(real, gFake) == NSOrderedAscending;

	gRealDotted = real.patchVersion ? [NSString stringWithFormat:@"%ld.%ld.%ld", (long)real.majorVersion, (long)real.minorVersion, (long)real.patchVersion]
	                                : [NSString stringWithFormat:@"%ld.%ld", (long)real.majorVersion, (long)real.minorVersion];
	gRealUnderscored = [gRealDotted stringByReplacingOccurrencesOfString:@"." withString:@"_"];
	gFakeUnderscored = [gFakeVersion stringByReplacingOccurrencesOfString:@"." withString:@"_"];
}

%ctor {
	@autoreleasepool {
		WABLogOpen();
		WABLog("---- WABotox %s loaded (pid %d) ----", WAB_TWEAK_VERSION, getpid());
		// Not _dyld_get_image_name(0): with a jailbreak's injected loader, image 0 is not the app.
		char exeBuf[PATH_MAX];
		uint32_t exeLen = sizeof(exeBuf);
		const char *exe = _NSGetExecutablePath(exeBuf, &exeLen) == 0 ? exeBuf : NSBundle.mainBundle.executablePath.fileSystemRepresentation;
		if (exe) {
			strlcpy(gBundleDir, exe, sizeof(gBundleDir));
			// Use the containing .app so extensions (…/X.app/PlugIns/Y.appex/Y) also match X.app/Frameworks.
			char *app = strstr(gBundleDir, ".app/");
			if (app) {
				app[4] = '\0';
			} else {
				char *slash = strrchr(gBundleDir, '/');
				if (slash) *slash = '\0';
			}
			const char *norm = WABNormPath(gBundleDir);
			if (norm != gBundleDir) memmove(gBundleDir, norm, strlen(norm) + 1);
			gBundleDirLen = strlen(gBundleDir);
		}

		WABLoadConfig();
		WABLog("bundle %s | real %s -> reporting %s (%s), spoof %d",
		       gBundleDir, gRealDotted.UTF8String, gFakeVersion.UTF8String, gFakeBuild.UTF8String, gSpoof);
		%init;

		_dyld_register_func_for_add_image(WABImageAdded);

		if (gSpoof) {
			MSHookFunction((void *)sysctlbyname, (void *)hook_sysctlbyname, (void **)&orig_sysctlbyname);
			MSHookFunction((void *)sysctl, (void *)hook_sysctl, (void **)&orig_sysctl);
			MSHookFunction((void *)uname, (void *)hook_uname, (void **)&orig_uname);
			MSHookFunction((void *)CFPropertyListCreateWithData, (void *)hook_CFPropertyListCreateWithData,
			               (void **)&orig_CFPropertyListCreateWithData);
			MSHookFunction((void *)CFBundleGetValueForInfoDictionaryKey, (void *)hook_CFBundleGetValueForInfoDictionaryKey,
			               (void **)&orig_CFBundleGetValueForInfoDictionaryKey);

			WABHookExport("METAAvailabilityIsIOSVersionEquivalentAvailable", (void *)hook_METAAvailability, (void **)&orig_METAAvailability);
			WABHookExport("METAOSBuildIsAtLeastiOSMajorVersion", (void *)hook_METAOSBuildIsAtLeast, (void **)&orig_METAOSBuildIsAtLeast);

			// Swift `#available` / dyld availability queries coming from the app itself.
			#define WAB_HOOK_AVAIL(name) do { \
				void *p = dlsym(RTLD_DEFAULT, name); \
				if (p) { MSHookFunction(p, (void *)hook_availabilityCheck, (void **)&orig_availabilityCheck); \
				         WABLog("availability hook: %s @ %p", name, p); } \
				else WABLog("availability symbol missing: %s", name); \
			} while (0)
			WAB_HOOK_AVAIL("_availability_version_check");
			WAB_HOOK_AVAIL("__availability_version_check");


			// Resolve the protobuf accessors now so the first login is covered; retry once the app is running.
			WABInstallReportingHooks(YES);
			WABInstallWebViewHooks();
			dispatch_async(dispatch_get_main_queue(), ^{ WABInstallReportingHooks(YES); WABInstallWebViewHooks(); });
		}
		WABInstallExpiryHooks();
		WABInstallAlertHooks();
		WABInstallChatInputBarHooks();
		WABInstallJailbreakHooks();
		WABInstallDeprecatedPlatformHook();

		// After launch only: 1.1.0 called objc_getClassList() here, which realises every class
		// inside dyld init and crashed WhatsApp at pc=0. The explicit hooks above and the alert
		// hook cover the window before the first sweep.
		for (int i = 1; i <= 3; i++)
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(i * 2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
				WABSweepAppImages();
			});
	}
}
