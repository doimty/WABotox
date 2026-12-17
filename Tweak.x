// WABotox: keeps WhatsApp / WhatsApp Business young on older iOS versions.
// Loaded into WhatsApp and WhatsApp Business only (see WABotox.plist).
//
// OS primitives: the version is spoofed only when the CALLER is code that ships
//          inside the app bundle (main binary, SharedModules, bundled frameworks).
//          System frameworks keep seeing the real OS.
// App hooks: WhatsApp-specific reporting setters and the expired-build state machine.
// Truthful on purpose: _swift_stdlib_operatingSystemVersion,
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
#import <mach/mach.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <dlfcn.h>
#import <errno.h>
#import <math.h>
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
#define WAB_TWEAK_VERSION "1.2.4"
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
static NSInteger gRealMajor;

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
static int gWABReboundSlots;

static void WABRebindImage(const struct mach_header_64 *mh, intptr_t slide);

// dyld may report the same file as /private/var/… or /var/…
static const char *WABNormPath(const char *p) {
	return (p && strncmp(p, "/private/var/", 13) == 0) ? p + 8 : p;
}

static void WABImageAdded(const struct mach_header *mh, intptr_t slide) {
	Dl_info info;
	if (!mh || !dladdr(mh, &info) || !info.dli_fname) return;
	Dl_info me;
	if (dladdr((void *)&WABImageAdded, &me) && me.dli_fbase == (void *)mh) return;

	const char *path = WABNormPath(info.dli_fname);
	int kind = 0;
	if (gBundleDirLen && strncmp(path, gBundleDir, gBundleDirLen) == 0 && path[gBundleDirLen] == '/')
		kind = WABCallerApp;
	else if (strstr(info.dli_fname, "/CFNetwork.framework/CFNetwork")) {
		// CFNetwork's sysctl/uname Darwin version is no longer faked; shared-cache calls use direct branches.
		kind = WABCallerCFNetwork;
	}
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
		if (kind == WABCallerApp && gSpoof) {
			WABRebindImage(mh64, slide);
			WABLog("rebound %s: %d slots", path, gWABReboundSlots);
		}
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
	if (!orig_sysctlbyname) { errno = ENOSYS; return -1; }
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
	if (!orig_sysctl) { errno = ENOSYS; return -1; }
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
	if (!orig_uname) { errno = ENOSYS; return -1; }
	int r = orig_uname(u);
	if (r == 0 && u && WAB_FROM(WABCallerApp | WABCallerCFNetwork)) {
		strlcpy(u->release, gFakeDarwinC, sizeof(u->release));
		WABRewriteKernelVersion(u->version, sizeof(u->version));
	}
	return r;
}

static BOOL WABWriteImportSlot(void **slot, void *replacement) {
	vm_address_t slotAddress = (vm_address_t)slot;
	vm_address_t pageAddress = slotAddress & ~((vm_address_t)vm_page_size - 1);
	vm_address_t regionAddress = pageAddress;
	vm_size_t regionSize = 0;
	vm_region_basic_info_data_64_t regionInfo;
	mach_msg_type_number_t regionInfoCount = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t objectName = MACH_PORT_NULL;
	kern_return_t kr = vm_region_64(mach_task_self(), &regionAddress, &regionSize,
	                                VM_REGION_BASIC_INFO_64, (vm_region_info_t)&regionInfo,
	                                &regionInfoCount, &objectName);
	if (objectName != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), objectName);
	if (kr != KERN_SUCCESS || regionSize < vm_page_size || pageAddress < regionAddress ||
	    pageAddress - regionAddress > regionSize - vm_page_size)
		return NO;

	vm_prot_t originalProtection = regionInfo.protection;
	if (originalProtection & VM_PROT_WRITE) {
		*(void * volatile *)slot = replacement;
		return YES;
	}

	kr = vm_protect(mach_task_self(), pageAddress, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
	if (kr != KERN_SUCCESS)
		kr = vm_protect(mach_task_self(), pageAddress, vm_page_size, FALSE,
		                VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
	if (kr != KERN_SUCCESS) return NO;

	*(void * volatile *)slot = replacement;
	vm_protect(mach_task_self(), pageAddress, vm_page_size, FALSE, originalProtection);
	return YES;
}

static void *WABReplacementForSymbol(const char *name, void *slotAddress, BOOL authenticated) {
	void *fn = NULL;
	if (strcmp(name, "_sysctlbyname") == 0)
		fn = (void *)hook_sysctlbyname;
	else if (strcmp(name, "_sysctl") == 0)
		fn = (void *)hook_sysctl;
	else if (strcmp(name, "_uname") == 0)
		fn = (void *)hook_uname;
	if (!fn) return NULL;
#if __has_feature(ptrauth_calls)
	if (authenticated)
		return ptrauth_sign_unauthenticated(ptrauth_strip(fn, ptrauth_key_function_pointer),
		                                    ptrauth_key_asia, slotAddress);
#endif
	return fn;
}

static void WABRebindImage(const struct mach_header_64 *mh, intptr_t slide) {
	gWABReboundSlots = 0;
	if (!mh || mh->magic != MH_MAGIC_64) return;
	Dl_info me;
	if (dladdr((void *)&WABRebindImage, &me) && me.dli_fbase == (void *)mh) return;

	const struct symtab_command *symtabCommand = NULL;
	const struct dysymtab_command *dysymtabCommand = NULL;
	uintptr_t linkeditBase = 0;
	const struct load_command *lc = (const struct load_command *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const struct load_command *)((const char *)lc + lc->cmdsize)) {
		if (lc->cmd == LC_SYMTAB) {
			symtabCommand = (const struct symtab_command *)lc;
		} else if (lc->cmd == LC_DYSYMTAB) {
			dysymtabCommand = (const struct dysymtab_command *)lc;
		} else if (lc->cmd == LC_SEGMENT_64) {
			const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
			if (strcmp(seg->segname, SEG_LINKEDIT) == 0)
				linkeditBase = (uintptr_t)slide + (uintptr_t)seg->vmaddr - (uintptr_t)seg->fileoff;
		}
	}
	if (!symtabCommand || !dysymtabCommand || !linkeditBase) return;

	const struct nlist_64 *symbols = (const struct nlist_64 *)(linkeditBase + symtabCommand->symoff);
	const char *strings = (const char *)(linkeditBase + symtabCommand->stroff);
	const uint32_t *indirectSymbols = (const uint32_t *)(linkeditBase + dysymtabCommand->indirectsymoff);
	lc = (const struct load_command *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const struct load_command *)((const char *)lc + lc->cmdsize)) {
		if (lc->cmd != LC_SEGMENT_64) continue;
		const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
		BOOL authenticated = strncmp(seg->segname, "__AUTH", 6) == 0;
		struct section_64 *section = (struct section_64 *)(seg + 1);
		for (uint32_t sectionIndex = 0; sectionIndex < seg->nsects; sectionIndex++, section++) {
			uint32_t sectionType = section->flags & SECTION_TYPE;
			if (sectionType != S_LAZY_SYMBOL_POINTERS && sectionType != S_NON_LAZY_SYMBOL_POINTERS)
				continue;
			BOOL sectionAuthenticated = authenticated || strcmp(section->sectname, "__auth_got") == 0;
			uint64_t slotCount = section->size / sizeof(void *);
			for (uint64_t slotIndex = 0; slotIndex < slotCount; slotIndex++) {
				uint64_t indirectIndex = (uint64_t)section->reserved1 + slotIndex;
				if (indirectIndex >= dysymtabCommand->nindirectsyms) break;
				uint32_t symbolIndex = indirectSymbols[indirectIndex];
				if (symbolIndex & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
				if (symbolIndex >= symtabCommand->nsyms) continue;
				const struct nlist_64 *symbol = &symbols[symbolIndex];
				if (symbol->n_un.n_strx >= symtabCommand->strsize) continue;
				const char *name = strings + symbol->n_un.n_strx;
				size_t nameLength = strnlen(name, symtabCommand->strsize - symbol->n_un.n_strx);
				if (nameLength == symtabCommand->strsize - symbol->n_un.n_strx) continue;
				void **slot = (void **)((uintptr_t)section->addr + (uintptr_t)slide + slotIndex * sizeof(void *));
				void *replacement = WABReplacementForSymbol(name, slot, sectionAuthenticated);
				if (replacement && WABWriteImportSlot(slot, replacement)) gWABReboundSlots++;
			}
		}
	}
}

// SharedModules reads SystemVersion.plist through CFReadStream + CFPropertyListCreateWithData.
static CFPropertyListRef (*orig_CFPropertyListCreateWithData)(CFAllocatorRef, CFDataRef, CFOptionFlags, CFPropertyListFormat *, CFErrorRef *);
static CFPropertyListRef hook_CFPropertyListCreateWithData(CFAllocatorRef alloc, CFDataRef data, CFOptionFlags opts, CFPropertyListFormat *fmt, CFErrorRef *err) {
	if (!orig_CFPropertyListCreateWithData) return NULL;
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
	if (!orig_CFBundleGetValueForInfoDictionaryKey) return NULL;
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
	if (!orig_METAAvailability) return 0;
	gTruth++;
	long r = orig_METAAvailability(a, b, c, d, e, f, g, h);
	gTruth--;
	static _Atomic int logged;
	if (atomic_fetch_add(&logged, 1) < 20) WABLog("METAAvailability(%ld) -> %ld", a, r);
	return r;
}
static WABGenericFn orig_METAOSBuildIsAtLeast;
static long hook_METAOSBuildIsAtLeast(long a, long b, long c, long d, long e, long f, long g, long h) {
	if (!orig_METAOSBuildIsAtLeast) return 0;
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
typedef bool (*WABAvailabilityFn)(uint32_t, WABBuildVersion *);
static WABAvailabilityFn orig_availabilityCheck, orig_availabilityCheckAlt;
static bool WABCheckAvailability(WABAvailabilityFn orig, void *caller, uint32_t count, WABBuildVersion *versions) {
	if (!orig) return false;
	bool r = orig(count, versions);
	if (r || !gSpoof || gTruth != 0 || !versions || count == 0) return r;
	if (!(WABCallerKind(caller) & WABCallerApp)) return r;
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

static bool hook_availabilityCheck(uint32_t count, WABBuildVersion *versions) {
	return WABCheckAvailability(orig_availabilityCheck, __builtin_return_address(0), count, versions);
}

static bool hook_availabilityCheckAlt(uint32_t count, WABBuildVersion *versions) {
	return WABCheckAvailability(orig_availabilityCheckAlt, __builtin_return_address(0), count, versions);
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
		if (!list) continue;
		Method found = NULL;
		for (unsigned int i = 0; i < n; i++)
			if (method_getName(list[i]) == sel) { found = list[i]; break; }
		free(list);
		if (found) { if (owner) *owner = c; return found; }
	}
	return NULL;
}

static Class WABSafeClassNamed(const char *name);
static BOOL WABCanHook(Class cls, SEL sel);
static void WABRecordHook(Class cls, SEL sel);

static BOOL WABSwapClass(Class cls, const char *selName, BOOL allowResolve, id (^make)(IMP orig, SEL sel)) {
	if (!cls) return NO;
	SEL sel = sel_registerName(selName);
	if (!WABCanHook(cls, sel)) return NO;
	Class owner = Nil;
	Method method = WABFindMethod(cls, sel, &owner);
	if (!method && allowResolve && class_getInstanceMethod(cls, sel))
		method = WABFindMethod(cls, sel, &owner);
	if (!method) return NO;
	IMP orig = method_getImplementation(method);
	if (!orig) return NO;
	IMP repl = imp_implementationWithBlock(make(orig, sel));
	if (!repl) return NO;
	if (owner == cls) {
		method_setImplementation(method, repl);
	} else if (!class_addMethod(cls, sel, repl, method_getTypeEncoding(method))) {
		imp_removeBlock(repl);
		return NO;
	}
	WABRecordHook(cls, sel);
	return YES;
}

static BOOL WABSwap(const char *className, const char *selName, BOOL allowResolve, id (^make)(IMP orig, SEL sel)) {
	return WABSwapClass(WABSafeClassNamed(className), selName, allowResolve, make);
}

#pragma mark - Chat bar

// 1.2.0: WAChatBar is a WADraggableInputView. WhatsApp positions it itself: its keyboard observer
// updates bottomInset/keyboardState and drives the bar's own constraints. 1.1.6-1.1.9 re-added a
// detached bar with tweak-owned Auto Layout pins and a fake focus cycle, so two layout systems
// fought over the bar and the keyboard left a blank bar. Now the tweak only snapshots the bar's
// own parent and constraints while the chat is healthy, and on return puts back exactly those
// (the same NSLayoutConstraint objects WhatsApp keeps and edits), then asks WhatsApp to relayout.

@interface WABChatBarState : NSObject
@property (nonatomic, weak) UIViewController *controller;
@property (nonatomic, weak) UIView *bar;
@property (nonatomic, strong) NSObject *appearance;
@property (nonatomic, weak) UIView *homeSuperview;
@property (nonatomic) NSUInteger homeIndex;
@property (nonatomic) BOOL homeTranslates;
@property (nonatomic) CGRect homeFrame;
@property (nonatomic, copy) NSArray<NSLayoutConstraint *> *homeConstraints;
@property (nonatomic, strong) UILayoutGuide *kbGuide;
@property (nonatomic, strong) NSLayoutConstraint *kbHeight;
@property (nonatomic, strong) NSLayoutConstraint *kbBarPin;
@property (nonatomic, weak) NSLayoutConstraint *nativeKeyboardPin;
@end

@implementation WABChatBarState
@end

static char gChatBarStateKey;

static id WABChatBarObject(id target, const char *name) {
	@try {
		SEL sel = sel_registerName(name);
		if ([target respondsToSelector:sel]) return ((id (*)(id, SEL))objc_msgSend)(target, sel);
	} @catch (id ex) { WABLog("chat bar: %s failed", name); }
	return nil;
}

static void WABChatBarUpdate(id target, const char *name) {
	@try {
		SEL sel = sel_registerName(name);
		if ([target respondsToSelector:sel]) ((void (*)(id, SEL))objc_msgSend)(target, sel);
	} @catch (id ex) { WABLog("chat bar: %s failed", name); }
}

static UIView *WABChatRoot(UIViewController *controller) {
	UIView *root = WABChatBarObject(controller, "viewIfLoaded");
	return [root isKindOfClass:[UIView class]] ? root : nil;
}

static UIView *WABVisibleChatRoot(WABChatBarState *state) {
	UIViewController *controller = state.controller;
	if (!state.appearance || !controller || controller.isBeingDismissed || controller.isMovingFromParentViewController ||
	    controller.presentedViewController) return nil;
	UINavigationController *navigation = controller.navigationController;
	if (navigation && navigation.visibleViewController != controller) return nil;
	UIView *root = WABChatRoot(controller);
	if (!root.window || root.hidden || root.alpha <= 0.01) return nil;
	return root;
}

static UIView *WABCurrentChatBar(WABChatBarState *state, Class barClass) {
	UIView *bar = WABChatBarObject(state.controller, "chatBar");
	if (![bar isKindOfClass:barClass] || ![bar isKindOfClass:[UIView class]]) return nil;
	id owner = WABChatBarObject(bar, "owningViewController");
	if (owner && owner != state.controller) return nil;
	if (state.bar != bar) {
		state.bar = bar;
		state.homeSuperview = nil;
		state.homeConstraints = nil;
	}
	return bar;
}

static BOOL WABConstraintTouches(NSLayoutConstraint *constraint, UIView *bar) {
	return constraint.firstItem == bar || constraint.secondItem == bar;
}

// Remember where WhatsApp itself put the bar: parent, z-order and every constraint (on the bar or
// any ancestor up to the chat root) that references it.
static void WABSnapshotChatBarHome(WABChatBarState *state, UIView *bar, UIView *root) {
	UIView *parent = bar.superview;
	if (!parent || !root || !(parent == root || [parent isDescendantOfView:root])) return;
	NSMutableArray<NSLayoutConstraint *> *found = [NSMutableArray array];
	for (NSLayoutConstraint *c in bar.constraints)
		if (c.isActive && WABConstraintTouches(c, bar)) [found addObject:c];
	for (UIView *view = parent; view; view = view.superview) {
		for (NSLayoutConstraint *c in view.constraints)
			if (c.isActive && WABConstraintTouches(c, bar) && ![found containsObject:c]) [found addObject:c];
		if (view == root) break;
	}
	state.homeSuperview = parent;
	state.homeIndex = [parent.subviews indexOfObject:bar];
	state.homeTranslates = bar.translatesAutoresizingMaskIntoConstraints;
	state.homeFrame = bar.frame;
	state.homeConstraints = found;
	if (WAB_DEBUG) WABLog("chat bar: snapshot parent=%p index=%lu translates=%d constraints=%lu frame=%s",
	                      (__bridge void *)parent, (unsigned long)state.homeIndex, state.homeTranslates,
	                      (unsigned long)found.count, NSStringFromCGRect(bar.frame).UTF8String);
}

static BOOL WABItemInTree(id item, UIView *root) {
	if (!item) return YES;
	if ([item isKindOfClass:[UIView class]]) return item == root || [(UIView *)item isDescendantOfView:root];
	if ([item isKindOfClass:[UILayoutGuide class]]) {
		UIView *owner = ((UILayoutGuide *)item).owningView;
		return owner && (owner == root || [owner isDescendantOfView:root] || [root isDescendantOfView:owner]);
	}
	return NO;
}

static void WABRemountChatBar(WABChatBarState *state, UIView *bar, UIView *root) {
	UIView *parent = state.homeSuperview;
	if (!parent || !(parent == root || [parent isDescendantOfView:root])) parent = root;
	NSUInteger index = MIN(state.homeIndex, parent.subviews.count);
	[parent insertSubview:bar atIndex:index];
	bar.translatesAutoresizingMaskIntoConstraints = state.homeConstraints.count ? state.homeTranslates : YES;
	NSMutableArray<NSLayoutConstraint *> *revive = [NSMutableArray array];
	UIView *tree = root.window ?: root;
	for (NSLayoutConstraint *c in state.homeConstraints)
		if (!c.isActive && WABItemInTree(c.firstItem, tree) && WABItemInTree(c.secondItem, tree)) [revive addObject:c];
	@try { [NSLayoutConstraint activateConstraints:revive]; }
	@catch (id ex) { WABLog("chat bar: reactivating constraints failed"); }
	if (!state.homeConstraints.count && !CGRectIsEmpty(state.homeFrame)) bar.frame = state.homeFrame;
	WABLog("chat bar: remounted parent=%p index=%lu constraints=%lu/%lu", (__bridge void *)parent,
	       (unsigned long)index, (unsigned long)revive.count, (unsigned long)state.homeConstraints.count);
}


static void WABDumpView(const char *tag, UIView *v) {
	if (!v) { WABLog("  %s: nil", tag); return; }
	CGRect inWin = v.window ? [v convertRect:v.bounds toView:nil] : CGRectNull;
	WABLog("  %s: %s %p super=%s win=%d hidden=%d alpha=%.2f frame=%s inWin=%s tf=%d tamic=%d layerHidden=%d",
	       tag, class_getName(object_getClass(v)), (__bridge void *)v, v.superview ? class_getName(object_getClass(v.superview)) : "nil",
	       v.window != nil, v.hidden, (double)v.alpha, NSStringFromCGRect(v.frame).UTF8String, NSStringFromCGRect(inWin).UTF8String,
	       !CGAffineTransformIsIdentity(v.transform), v.translatesAutoresizingMaskIntoConstraints, v.layer.hidden);
}

static void WABDumpIvars(const char *tag, id obj) {
	if (!obj) return;
	unsigned int count = 0;
	Ivar *ivars = class_copyIvarList(object_getClass(obj), &count);
	for (unsigned int i = 0; i < count; i++) {
		ptrdiff_t off = ivar_getOffset(ivars[i]);
		const unsigned char *b = (const unsigned char *)(__bridge void *)obj + off;
		WABLog("  %s.%s @%ld = %02x %02x %02x %02x %02x %02x %02x %02x", tag, ivar_getName(ivars[i]), (long)off,
		       b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
	}
	free(ivars);
}

static void WABDumpChatBar(const char *why, UIViewController *controller, UIView *bar) {
	if (!WAB_DEBUG) return;
	@try {
		if (!bar) bar = WABChatBarObject(controller, "chatBar");
		WABLog("dump[%s] vc=%p visible=%d", why, (__bridge void *)controller,
		       controller.navigationController ? controller.navigationController.visibleViewController == controller : -1);
		WABDumpView("bar", bar);
		WABDumpView("container", WABChatBarObject(bar, "containerView"));
		id composer = WABChatBarObject(bar, "composerView");
		if ([composer isKindOfClass:[UIView class]]) WABDumpView("composer", composer);
		SEL ks = sel_registerName("keyboardState"), bi = sel_registerName("bottomInset"), cv = sel_registerName("isCoveredByViewController");
		WABLog("  keyboardState=%llu bottomInset=%.1f covered=%d keyboardVisible=%d",
		       [bar respondsToSelector:ks] ? ((unsigned long long (*)(id, SEL))objc_msgSend)(bar, ks) : 999ULL,
		       [bar respondsToSelector:bi] ? ((double (*)(id, SEL))objc_msgSend)(bar, bi) : -1.0,
		       [bar respondsToSelector:cv] ? ((BOOL (*)(id, SEL))objc_msgSend)(bar, cv) : -1,
		       [bar respondsToSelector:@selector(isKeyboardVisible)] ? ((BOOL (*)(id, SEL))objc_msgSend)(bar, @selector(isKeyboardVisible)) : -1);
		WABDumpIvars("vis", WABChatBarObject(bar, "visibilityState"));
		for (NSLayoutConstraint *c in bar.superview.constraints)
			if (c.firstItem == bar || c.secondItem == bar)
				WABLog("  c: %s.%ld %ld %s.%ld k=%.1f p=%.0f active=%d", class_getName(object_getClass(c.firstItem)), (long)c.firstAttribute,
				       (long)c.relation, c.secondItem ? class_getName(object_getClass(c.secondItem)) : "-", (long)c.secondAttribute,
				       (double)c.constant, (double)c.priority, c.isActive);
	} @catch (id ex) { WABLog("dump failed"); }
}


#pragma mark Keyboard guide replacement (iOS < 16)

// Device logs (1.2.1): WhatsApp pins WAChatBar.bottom == view.keyboardLayoutGuide.top (required).
// On iOS 15 that guide comes back wrong after the chat view leaves the window (info page push):
// on return its top sits ~115pt below the screen, so the bar is laid out at y=926 on a 926pt
// screen - present, not hidden, just off screen - and with the keyboard up it hides behind it.
// On iOS < 16 swap that one constraint for a tweak-owned guide driven by keyboard notifications.

static NSHashTable<WABChatBarState *> *gKeyboardStates;
static CGRect gKeyboardEndFrame;   // screen coordinates, CGRectNull when hidden
static BOOL gKeyboardShown;

static BOOL WABIsKeyboardGuide(id item) {
	if (!item || ![item isKindOfClass:[UILayoutGuide class]]) return NO;
	if ([UIView instancesRespondToSelector:@selector(keyboardLayoutGuide)]) {
		UIView *owner = ((UILayoutGuide *)item).owningView;
		if (owner && item == owner.keyboardLayoutGuide) return YES;
	}
	return strstr(class_getName(object_getClass(item)), "Keyboard") != NULL;
}

static CGFloat WABKeyboardOverlap(UIView *root) {
	CGFloat safe = root.safeAreaInsets.bottom;
	if (!gKeyboardShown || CGRectIsNull(gKeyboardEndFrame) || !root.window) return safe;
	UIScreen *screen = root.window.screen ?: [UIScreen mainScreen];
	CGRect kb = [root convertRect:gKeyboardEndFrame fromCoordinateSpace:screen.coordinateSpace];
	CGFloat overlap = CGRectGetMaxY(root.bounds) - CGRectGetMinY(kb);
	if (!isfinite(overlap) || overlap < 0) overlap = 0;
	if (overlap > root.bounds.size.height) overlap = 0;
	return MAX(overlap, safe);
}

static void WABUpdateKeyboardGuide(WABChatBarState *state, UIView *root) {
	if (!state.kbHeight || !root) return;
	CGFloat h = WABKeyboardOverlap(root);
	if (fabs(state.kbHeight.constant - h) > 0.5) state.kbHeight.constant = h;
}

static void WABInstallKeyboardGuide(WABChatBarState *state, UIView *bar, UIView *root) {
	if (gRealMajor <= 0 || gRealMajor >= 16) return;
	UIView *parent = bar.superview;
	if (!parent || !(parent == root || [parent isDescendantOfView:root])) return;
	NSLayoutConstraint *native = nil;
	for (UIView *view = parent; view && !native; view = view.superview) {
		for (NSLayoutConstraint *c in view.constraints) {
			if (!c.isActive || c == state.kbBarPin) continue;
			if (c.firstItem == bar && c.firstAttribute == NSLayoutAttributeBottom && WABIsKeyboardGuide(c.secondItem)) { native = c; break; }
			if (c.secondItem == bar && c.secondAttribute == NSLayoutAttributeBottom && WABIsKeyboardGuide(c.firstItem)) { native = c; break; }
		}
		if (view == root) break;
	}
	if (!state.kbGuide || state.kbGuide.owningView != root) {
		if (state.kbGuide.owningView) {
			if (state.kbBarPin) state.kbBarPin.active = NO;
			[state.kbGuide.owningView removeLayoutGuide:state.kbGuide];
		}
		UILayoutGuide *guide = [UILayoutGuide new];
		guide.identifier = @"WABKeyboardGuide";
		[root addLayoutGuide:guide];
		NSLayoutConstraint *height = [guide.heightAnchor constraintEqualToConstant:root.safeAreaInsets.bottom];
		[NSLayoutConstraint activateConstraints:@[
			[guide.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
			[guide.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
			[guide.bottomAnchor constraintEqualToAnchor:root.bottomAnchor], height]];
		state.kbGuide = guide;
		state.kbHeight = height;
		state.kbBarPin = nil;
	}
	if (native) {
		native.active = NO;
		state.nativeKeyboardPin = native;
		WABLog("chat bar: replaced native keyboard guide pin k=%.1f", (double)native.constant);
	}
	if (!state.kbBarPin && (native || state.nativeKeyboardPin)) {
		CGFloat k = native ? (native.firstItem == bar ? native.constant : -native.constant) : 0;
		NSLayoutConstraint *pin = [bar.bottomAnchor constraintEqualToAnchor:state.kbGuide.topAnchor constant:k];
		pin.priority = native ? native.priority : UILayoutPriorityRequired;
		pin.identifier = @"WABKeyboardPin";
		state.kbBarPin = pin;
	}
	if (state.kbBarPin && !state.kbBarPin.isActive) state.kbBarPin.active = YES;
	if (!gKeyboardStates) gKeyboardStates = [NSHashTable weakObjectsHashTable];
	[gKeyboardStates addObject:state];
	WABUpdateKeyboardGuide(state, root);
}

static void WABKeyboardChanged(NSNotification *note, BOOL shown) {
	@try {
		NSValue *end = note.userInfo[UIKeyboardFrameEndUserInfoKey];
		gKeyboardShown = shown && end;
		gKeyboardEndFrame = end ? end.CGRectValue : CGRectNull;
		if (gKeyboardShown) {
			CGRect screen = [UIScreen mainScreen].bounds;
			if (CGRectGetMinY(gKeyboardEndFrame) >= CGRectGetMaxY(screen) - 0.5 || CGRectIsEmpty(gKeyboardEndFrame)) gKeyboardShown = NO;
		}
		double duration = [note.userInfo[UIKeyboardAnimationDurationUserInfoKey] doubleValue];
		NSInteger curve = [note.userInfo[UIKeyboardAnimationCurveUserInfoKey] integerValue];
		for (WABChatBarState *state in gKeyboardStates.allObjects) {
			UIView *root = state.kbGuide.owningView;
			if (!root.window || !state.kbBarPin.isActive) continue;
			WABUpdateKeyboardGuide(state, root);
			if (duration > 0) {
				[UIView animateWithDuration:duration delay:0 options:(UIViewAnimationOptions)(curve << 16) | UIViewAnimationOptionBeginFromCurrentState
				                 animations:^{ [root layoutIfNeeded]; } completion:nil];
			} else {
				[root layoutIfNeeded];
			}
		}
	} @catch (id ex) { WABLog("chat bar: keyboard update failed"); }
}

static void WABObserveKeyboard(void) {
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		gKeyboardEndFrame = CGRectNull;
		NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
		[nc addObserverForName:UIKeyboardWillChangeFrameNotification object:nil queue:[NSOperationQueue mainQueue]
		            usingBlock:^(NSNotification *n) { WABKeyboardChanged(n, YES); }];
		[nc addObserverForName:UIKeyboardWillHideNotification object:nil queue:[NSOperationQueue mainQueue]
		            usingBlock:^(NSNotification *n) { WABKeyboardChanged(n, NO); }];
	});
}

static void WABRestoreChatBar(WABChatBarState *state, Class barClass, int delay) {
	char why[32]; snprintf(why, sizeof(why), "restore %dms", delay);
	WABDumpChatBar(why, state.controller, nil);
	UIView *root = WABVisibleChatRoot(state);
	if (!root) { WABLog("chat bar: %dms chat not visible", delay); return; }
	UIView *bar = WABCurrentChatBar(state, barClass);
	if (!bar || bar == root || [root isDescendantOfView:bar]) return;
	BOOL detached = !bar.superview || ![bar isDescendantOfView:root];
	if (WAB_DEBUG) WABLog("chat bar: %dms bar=%p parent=%p detached=%d hidden=%d alpha=%.2f frame=%s",
	                      delay, (__bridge void *)bar, (__bridge void *)bar.superview, detached, bar.hidden,
	                      (double)bar.alpha, NSStringFromCGRect(bar.frame).UTF8String);
	if (!detached) {
		WABInstallKeyboardGuide(state, bar, root);
		[root layoutIfNeeded];
	}
	if (!detached && !bar.hidden && bar.alpha > 0.01 && CGRectIntersectsRect(root.bounds, [bar convertRect:bar.bounds toView:root])) {
		WABSnapshotChatBarHome(state, bar, root);
		return;
	}
	if (detached) {
		WABRemountChatBar(state, bar, root);
		WABInstallKeyboardGuide(state, bar, root);
	}
	if (bar.hidden) bar.hidden = NO;
	if (bar.alpha < 1.0) bar.alpha = 1.0;
	WABLog("chat bar: %dms after unhide hidden=%d", delay, bar.hidden);
	// Let WhatsApp recompute width, keyboard inset and height with its own code.
	WABChatBarUpdate(bar, "updateInitialWidth");
	WABChatBarUpdate(bar, "updateBottomInset");
	WABChatBarUpdate(bar, "invalidateLayout");
	WABChatBarUpdate(bar, "setNeedsUpdateHeight");
	WABChatBarUpdate(bar, "updateVisibleStateOfTextInputModeViews");
	[bar setNeedsUpdateConstraints];
	[root setNeedsLayout];
	[root layoutIfNeeded];
}

static void WABChatBarWillDisappear(UIViewController *controller, UIView *bar) {
	@try {
		if (![NSThread isMainThread]) return;
		WABChatBarState *state = objc_getAssociatedObject(controller, &gChatBarStateKey);
		if (!state || (bar && bar != state.bar)) return;
		state.appearance = nil;
		WABDumpChatBar(bar ? "bar willDisappear" : "vc willDisappear", controller, nil);
		UIView *current = state.bar;
		UIView *root = WABChatRoot(controller);
		if (current.superview && root && [current isDescendantOfView:root]) WABSnapshotChatBarHome(state, current, root);
	} @catch (id ex) { WABLog("chat bar: recording departure failed"); }
}

static void WABScheduleChatBarRestore(UIViewController *controller, UIView *bar, Class controllerClass, Class barClass) {
	@try {
		if (![NSThread isMainThread] || ![controller isKindOfClass:controllerClass] ||
		    ![controller isKindOfClass:[UIViewController class]]) return;
		if (bar && WABChatBarObject(controller, "chatBar") != bar) return;
		WABChatBarState *state = objc_getAssociatedObject(controller, &gChatBarStateKey);
		if (!state) {
			state = [WABChatBarState new];
			state.controller = controller;
			objc_setAssociatedObject(controller, &gChatBarStateKey, state, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
		}
		WABCurrentChatBar(state, barClass);
		NSObject *appearance = [NSObject new];
		state.appearance = appearance;
		static const int delays[] = {0, 250, 1000};
		for (size_t index = 0; index < sizeof(delays) / sizeof(*delays); index++) {
			int delay = delays[index];
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)delay * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
				@try {
					if (state.appearance == appearance) WABRestoreChatBar(state, barClass, delay);
				} @catch (id ex) { WABLog("chat bar: %dms restore failed", delay); }
			});
		}
	} @catch (id ex) { WABLog("chat bar: scheduling failed"); }
}

static void WABInstallChatBarHooks(void) {
	@try {
		Class barClass = NSClassFromString(@"WAChatBar");
		Class controllerClass = NSClassFromString(@"WAChatViewController");
		if (!barClass || !controllerClass) return;
		WABObserveKeyboard();
		BOOL barHook = WABSwapClass(barClass, "didAppearInViewController:", NO, ^id(IMP orig, SEL sel) {
			return ^(id self, id controller) {
				((void (*)(id, SEL, id))orig)(self, sel, controller);
				WABScheduleChatBarRestore(controller, self, controllerClass, barClass);
			};
		});
		BOOL leavingHook = WABSwapClass(barClass, "willDisappearInViewController:", NO, ^id(IMP orig, SEL sel) {
			return ^(id self, id controller) {
				WABChatBarWillDisappear(controller, self);
				((void (*)(id, SEL, id))orig)(self, sel, controller);
			};
		});
		BOOL controllerHook = WABSwapClass(controllerClass, "viewDidAppear:", NO, ^id(IMP orig, SEL sel) {
			return ^(id self, BOOL animated) {
				((void (*)(id, SEL, BOOL))orig)(self, sel, animated);
				WABScheduleChatBarRestore(self, nil, controllerClass, barClass);
			};
		});
		BOOL controllerLeavingHook = WABSwapClass(controllerClass, "viewWillDisappear:", NO, ^id(IMP orig, SEL sel) {
			return ^(id self, BOOL animated) {
				WABChatBarWillDisappear(self, nil);
				((void (*)(id, SEL, BOOL))orig)(self, sel, animated);
			};
		});
		if (WAB_DEBUG) {
			WABSwapClass(barClass, "setHidden:", NO, ^id(IMP orig, SEL sel) {
				return ^(id self, BOOL hidden) {
					WABLog("chat bar: setHidden:%d (was %d)", hidden, [(UIView *)self isHidden]);
					((void (*)(id, SEL, BOOL))orig)(self, sel, hidden);
				};
			});
			const char *life[] = {"willAppearInViewController:", "didDisappearInViewController:", "resignFirstResponderOnDisappearInViewController:", "showKeyboardFromViewController:"};
			for (size_t i = 0; i < sizeof(life) / sizeof(*life); i++) {
				const char *name = life[i];
				WABSwapClass(barClass, name, NO, ^id(IMP orig, SEL sel) {
					return ^(id self, id controller) {
						WABLog("chat bar: %s", name);
						((void (*)(id, SEL, id))orig)(self, sel, controller);
						WABDumpChatBar(name, controller, self);
					};
				});
			}
			[[NSNotificationCenter defaultCenter] addObserverForName:UIKeyboardDidShowNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *n) {
				WABLog("keyboard did show %s", NSStringFromCGRect([n.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue]).UTF8String);
			}];
			[[NSNotificationCenter defaultCenter] addObserverForName:UIKeyboardDidHideNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *n) {
				WABLog("keyboard did hide");
			}];
		}
		WABLog("chat bar hooks: WAChatBar=%d leaving=%d WAChatViewController=%d leaving=%d",
		       barHook, leavingHook, controllerHook, controllerLeavingHook);
	} @catch (id ex) { WABLog("chat bar hook installation failed"); }
}

#pragma mark - Class-agnostic sweep

// WhatsApp renames and re-homes classes between releases. A hook pinned to "WARootViewController"
// stops existing the day the method moves to another class, and nothing in the app reports it.
// Everything below matches by selector name across every loaded class instead.

#define WAB_MAX_HOOK_KEYS 512
typedef struct { Class cls; SEL sel; } WABHookKey;
static WABHookKey gHookedKeys[WAB_MAX_HOOK_KEYS];
static _Atomic int gHookedKeyCount;

static BOOL WABCanHook(Class cls, SEL sel) {
	int count = atomic_load(&gHookedKeyCount);
	if (count >= WAB_MAX_HOOK_KEYS) return NO;
	for (int index = 0; index < count; index++)
		if (gHookedKeys[index].cls == cls && gHookedKeys[index].sel == sel) return NO;
	return YES;
}

static void WABRecordHook(Class cls, SEL sel) {
	int count = atomic_load(&gHookedKeyCount);
	if (count >= WAB_MAX_HOOK_KEYS) return;
	gHookedKeys[count] = (WABHookKey){cls, sel};
	atomic_store(&gHookedKeyCount, count + 1);
	WABLog("hook -[%s %s]", class_getName(cls), sel_getName(sel));
}

static BOOL WABNameMatchesAny(const char *name, const char *const *pats, size_t n) {
	for (size_t i = 0; i < n; i++)
		if (strstr(name, pats[i])) return YES;
	return NO;
}

// Kill a method according to its own return type, so the same selector works wherever it lives.
static BOOL WABKillMethod(Class cls, Method m, BOOL shouldReturn) {
	SEL sel = method_getName(m);
	if (!WABCanHook(cls, sel)) return NO;
	char ret[8] = {0};
	method_getReturnType(m, ret, sizeof(ret) - 1);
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
	if (!repl) return NO;
	method_setImplementation(m, repl);
	WABRecordHook(cls, sel);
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
	if (strcmp(clsName, "WABlockScreenshotViewProvider") == 0) return;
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
			IMP orig = method_getImplementation(methods[j]);
			SEL sel = method_getName(methods[j]);
			if (!orig || !WABCanHook(cls, sel)) continue;
			NSString *fixed = isVersion ? gFakeVersion : gFakeBuild;
			IMP repl = imp_implementationWithBlock(^(id self, id value) {
				((void (*)(id, SEL, id))orig)(self, sel, fixed);
			});
			if (!repl) continue;
			method_setImplementation(methods[j], repl);
			WABRecordHook(cls, sel);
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
	if (!raw) return Nil;
	uintptr_t bits = raw->bits;
	int isSwift = (bits & WAB_FAST_IS_SWIFT_MASK) != 0;
	if (outSwift) *outSwift = isSwift;
	uintptr_t data = WABStripPtr(bits) & WAB_FAST_DATA_MASK;
	if (!data) return Nil;
	uint32_t flags = *(const volatile uint32_t *)data;
	if (flags & WAB_RW_REALIZED) return (__bridge Class)(void *)raw;
	if (isSwift) return Nil;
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
	       swept, objcClasses, swiftSeen, swiftSkipped, atomic_load(&gHookedKeyCount));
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
		return ^(id self, unsigned long long state) {
			if (state == 12) return;
			((void (*)(id, SEL, unsigned long long))orig)(self, sel, state);
		};
	});
	WABSwap("WARootViewController", "transitionToState:onLogoutTransitionCompletion:", NO, ^id(IMP orig, SEL sel) {
		return ^(id self, unsigned long long state, id completion) {
			if (state == 12) return;
			((void (*)(id, SEL, unsigned long long, id))orig)(self, sel, state, completion);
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


// Crash report 2026-12-16 (iOS 15.1.1): SIGABRT "unrecognized selector" inside WhatsApp's MetricKit
// subscriber, called from -[MXMetricManager _checkAndDeliverMetricReports]. The availability cap
// (15.5) is above the real OS, so WhatsApp's iOS 15.2+ MetricKit branches run and message APIs
// that 15.1 does not have. MetricKit only feeds WhatsApp's own performance telemetry, so while the
// real OS is below the cap the app is simply not subscribed and no payload is ever delivered.
static void WABInstallMetricKitGuard(void) {
	static BOOL done;
	if (done) return;
	NSOperatingSystemVersion real = [[NSProcessInfo processInfo] operatingSystemVersion];
	if (real.majorVersion > WAB_AVAIL_CAP_MAJOR ||
	    (real.majorVersion == WAB_AVAIL_CAP_MAJOR && real.minorVersion >= WAB_AVAIL_CAP_MINOR)) { done = YES; return; }
	if (!objc_getClass("MXMetricManager")) return;
	done = WABSwap("MXMetricManager", "addSubscriber:", NO, ^id(IMP orig, SEL sel) {
		return ^(id self, id subscriber) {
			WABLog("MetricKit subscriber dropped: %s", subscriber ? class_getName(object_getClass(subscriber)) : "nil");
		};
	});
	WABLog("MetricKit guard %s", done ? "installed" : "unavailable");
}

static void WABInstallAlertHooks(void) {
	static BOOL done;
	if (done) return;
	done = WABSwap("UIViewController", "presentViewController:animated:completion:", NO, ^id(IMP orig, SEL sel) {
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
	WABLog("alert hooks %s", done ? "installed" : "unavailable");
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
	gRealMajor = real.majorVersion;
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
		orig_sysctlbyname = sysctlbyname;
		orig_sysctl = sysctl;
		orig_uname = uname;
		WABLog("bundle %s | real %s -> reporting %s (%s), spoof %d",
		       gBundleDir, gRealDotted.UTF8String, gFakeVersion.UTF8String, gFakeBuild.UTF8String, gSpoof);
		%init;

		_dyld_register_func_for_add_image(WABImageAdded);

		if (gSpoof) {
			MSHookFunction((void *)CFPropertyListCreateWithData, (void *)hook_CFPropertyListCreateWithData,
			               (void **)&orig_CFPropertyListCreateWithData);
			MSHookFunction((void *)CFBundleGetValueForInfoDictionaryKey, (void *)hook_CFBundleGetValueForInfoDictionaryKey,
			               (void **)&orig_CFBundleGetValueForInfoDictionaryKey);

			WABHookExport("METAAvailabilityIsIOSVersionEquivalentAvailable", (void *)hook_METAAvailability, (void **)&orig_METAAvailability);
			WABHookExport("METAOSBuildIsAtLeastiOSMajorVersion", (void *)hook_METAOSBuildIsAtLeast, (void **)&orig_METAOSBuildIsAtLeast);

			// Swift `#available` / dyld availability queries coming from the app itself.
			void *availability = dlsym(RTLD_DEFAULT, "_availability_version_check");
			void *alternate = dlsym(RTLD_DEFAULT, "__availability_version_check");
			if (availability)
				MSHookFunction(availability, (void *)hook_availabilityCheck, (void **)&orig_availabilityCheck);
			if (alternate && alternate != availability)
				MSHookFunction(alternate, (void *)hook_availabilityCheckAlt, (void **)&orig_availabilityCheckAlt);
			WABLog("availability symbols: _availability_version_check=%p __availability_version_check=%p", availability, alternate);

			// Resolve the protobuf accessors now so the first login is covered; retry once the app is running.
			WABInstallReportingHooks(YES);
			WABInstallWebViewHooks();
			dispatch_async(dispatch_get_main_queue(), ^{ WABInstallReportingHooks(YES); WABInstallWebViewHooks(); });
		}
		WABInstallExpiryHooks();
		WABInstallAlertHooks();
		WABInstallMetricKitGuard();
		WABInstallJailbreakHooks();
		WABInstallDeprecatedPlatformHook();
		dispatch_async(dispatch_get_main_queue(), ^{ WABInstallMetricKitGuard(); WABInstallChatBarHooks(); });

		// After launch only: 1.1.0 called objc_getClassList() here, which realises every class
		// inside dyld init and crashed WhatsApp at pc=0. The explicit hooks above and the alert
		// hook cover the window before the first sweep.
		for (int i = 1; i <= 3; i++)
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(i * 2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
				WABSweepAppImages();
			});
	}
}
