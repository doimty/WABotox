/*
 * TrollFools injects this standalone dylib into WhatsApp/WhatsAppSMB/Muse.
 * It is kept independent because a RootHide tweak cannot inject into the
 * TrollStore app, and the substrate path is unavailable there.
 *
 * v2 adds file diagnostics to identify which image-loading path the app uses.
 * It keeps the implementation to Objective-C runtime swizzling for iOS 15+.
 */

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>
#import <objc/runtime.h>
#import <stdatomic.h>

static IMP MuseOrigSystemImageNamed;
static IMP MuseOrigSystemImageNamedWithConfiguration;
static IMP MuseOrigSystemImageNamedCompatibleWithTraitCollection;
static IMP MuseOrigSystemImageNamedVariableValueWithConfiguration;
static IMP MuseOrigSystemImageNamedWithConfigurationVariableValue;
static IMP MuseOrigPrivateSystemImageNamed;
static IMP MuseOrigPrivateSystemImageNamedWithConfiguration;
static IMP MuseOrigImageNamed;
static IMP MuseOrigImageNamedInBundleWithConfiguration;
static IMP MuseOrigPrivateImageNamed;

typedef UIImage *(*MuseImageNamedIMP)(id, SEL, NSString *);
typedef UIImage *(*MuseImageNamedWithObjectIMP)(id, SEL, NSString *, id);
typedef UIImage *(*MuseImageNamedWithVariableAndConfigurationIMP)(id, SEL, NSString *, double, id);
typedef UIImage *(*MuseImageNamedWithConfigurationAndVariableIMP)(id, SEL, NSString *, id, double);
typedef UIImage *(*MuseImageNamedInBundleWithConfigurationIMP)(id, SEL, NSString *, NSBundle *, id);

static NSObject *MuseLogMutex;
static dispatch_once_t MuseLogMutexOnce;
static NSArray<NSString *> *MuseLogPaths;
static BOOL MuseLogPathsResolved;
static _Atomic NSUInteger MuseLogLineCount;
static BOOL MuseLogCapLineWritten;

static void MuseResolveLogPaths(void) {
    if (MuseLogPathsResolved) return;

    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    NSArray<NSString *> *cacheDirectories = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
    NSString *containerCaches = cacheDirectories.firstObject;
    if (containerCaches.length > 0) {
        [paths addObject:[containerCaches stringByAppendingPathComponent:@"MuseSFCompat.log"]];
    }
    [paths addObject:@"/var/mobile/Library/Caches/MuseSFCompat.log"];

    MuseLogPaths = [paths copy];
    MuseLogPathsResolved = YES;
}

static BOOL MuseAppendLineAtPath(NSString *path, NSData *data) {
    NSFileManager *fileManager = [NSFileManager defaultManager];
    NSString *directory = [path stringByDeletingLastPathComponent];
    NSError *error = nil;
    if (![fileManager createDirectoryAtPath:directory
                withIntermediateDirectories:YES
                                 attributes:nil
                                      error:&error]) {
        return NO;
    }

    if (![fileManager fileExistsAtPath:path] &&
        ![fileManager createFileAtPath:path contents:nil attributes:nil]) {
        return NO;
    }

    NSFileHandle *file = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!file) return NO;

    BOOL succeeded = NO;
    @try {
        [file seekToEndOfFile];
        [file writeData:data];
        succeeded = YES;
    } @catch (__unused NSException *exception) {
        succeeded = NO;
    } @finally {
        @try {
            [file closeFile];
        } @catch (__unused NSException *exception) {
        }
    }
    return succeeded;
}

static void MuseWriteFileLine(NSString *line) {
    MuseResolveLogPaths();
    NSData *data = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return;

    for (NSString *path in MuseLogPaths) {
        if (MuseAppendLineAtPath(path, data)) return;
    }
}

// All file access, line counting, and NSLog output are serialized here. This
// path uses Foundation only and never calls UIImage, so hooked calls cannot
// recurse through the diagnostic logger.
static void MuseLog(BOOL alwaysWrite, NSString *format, ...) {
    dispatch_once(&MuseLogMutexOnce, ^{
        MuseLogMutex = [[NSObject alloc] init];
    });

    va_list arguments;
    va_start(arguments, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:arguments];
    va_end(arguments);

    @synchronized (MuseLogMutex) {
        if (!alwaysWrite) {
            if (atomic_load_explicit(&MuseLogLineCount, memory_order_relaxed) >= 2000) {
                if (MuseLogCapLineWritten) return;
                MuseLogCapLineWritten = YES;
                message = @"log cap reached";
            } else {
                atomic_fetch_add_explicit(&MuseLogLineCount, 1, memory_order_relaxed);
            }
        }

        NSString *line = [NSString stringWithFormat:@"[MuseSFCompat v5] %@ %@",
                          [[NSDate date] description], message ?: @""];
        MuseWriteFileLine(line);
        NSLog(@"%@", line);
    }
}

static NSString *MuseFallbackSymbolName(NSString *name) {
    // list.clipboard is left nil on purpose: WhatsApp has its own fallback for it.
    if ([name isEqualToString:@"key.horizontal"]) return @"key.fill";
    if ([name isEqualToString:@"dollarsign.arrow.circlepath"]) return @"dollarsign.circle";
    return nil;
}

static void MuseLogImageCall(NSString *selectorName, NSString *name, UIImage *originalImage, BOOL fallbackUsed, NSString *mappedName) {
    MuseLog(NO, @"selector=%@ imageName=%@ originalResult=%@ fallback=%@ mappedName=%@",
            selectorName,
            name ?: @"(null)",
            originalImage ? @"non-nil" : @"nil",
            fallbackUsed ? @"substituted" : @"no",
            mappedName ?: @"(none)");
}

static UIImage *MuseSystemImageNamed(id self, SEL _cmd, NSString *name) {
    MuseImageNamedIMP original = (MuseImageNamedIMP)MuseOrigSystemImageNamed;
    UIImage *image = original(self, _cmd, name);
    BOOL originalWasNil = image == nil;
    BOOL fallbackUsed = originalWasNil && name.length > 0;
    NSString *mappedName = fallbackUsed ? MuseFallbackSymbolName(name) : nil;
    if (!mappedName) fallbackUsed = NO;
    if (fallbackUsed) image = original(self, _cmd, mappedName);
    MuseLogImageCall(@"systemImageNamed:", name, originalWasNil ? nil : image, fallbackUsed, mappedName);
    return image;
}

static UIImage *MuseSystemImageNamedWithConfiguration(id self, SEL _cmd, NSString *name, id configuration) {
    MuseImageNamedWithObjectIMP original = (MuseImageNamedWithObjectIMP)MuseOrigSystemImageNamedWithConfiguration;
    UIImage *image = original(self, _cmd, name, configuration);
    BOOL originalWasNil = image == nil;
    BOOL fallbackUsed = originalWasNil && name.length > 0;
    NSString *mappedName = fallbackUsed ? MuseFallbackSymbolName(name) : nil;
    if (!mappedName) fallbackUsed = NO;
    if (fallbackUsed) image = original(self, _cmd, mappedName, configuration);
    MuseLogImageCall(@"systemImageNamed:withConfiguration:", name, originalWasNil ? nil : image, fallbackUsed, mappedName);
    return image;
}

static UIImage *MuseSystemImageNamedCompatibleWithTraitCollection(id self, SEL _cmd, NSString *name, UITraitCollection *traits) {
    typedef UIImage *(*IMPType)(id, SEL, NSString *, UITraitCollection *);
    IMPType original = (IMPType)MuseOrigSystemImageNamedCompatibleWithTraitCollection;
    UIImage *image = original(self, _cmd, name, traits);
    BOOL originalWasNil = image == nil;
    BOOL fallbackUsed = originalWasNil && name.length > 0;
    NSString *mappedName = fallbackUsed ? MuseFallbackSymbolName(name) : nil;
    if (!mappedName) fallbackUsed = NO;
    if (fallbackUsed) image = original(self, _cmd, mappedName, traits);
    MuseLogImageCall(@"systemImageNamed:compatibleWithTraitCollection:", name, originalWasNil ? nil : image, fallbackUsed, mappedName);
    return image;
}

static UIImage *MuseSystemImageNamedVariableValueWithConfiguration(id self, SEL _cmd, NSString *name, double variableValue, id configuration) {
    MuseImageNamedWithVariableAndConfigurationIMP original = (MuseImageNamedWithVariableAndConfigurationIMP)MuseOrigSystemImageNamedVariableValueWithConfiguration;
    UIImage *image = original(self, _cmd, name, variableValue, configuration);
    BOOL originalWasNil = image == nil;
    BOOL fallbackUsed = originalWasNil && name.length > 0;
    NSString *mappedName = fallbackUsed ? MuseFallbackSymbolName(name) : nil;
    if (!mappedName) fallbackUsed = NO;
    if (fallbackUsed) image = original(self, _cmd, mappedName, variableValue, configuration);
    MuseLogImageCall(@"systemImageNamed:variableValue:withConfiguration:", name, originalWasNil ? nil : image, fallbackUsed, mappedName);
    return image;
}

static UIImage *MuseSystemImageNamedWithConfigurationVariableValue(id self, SEL _cmd, NSString *name, id configuration, double variableValue) {
    MuseImageNamedWithConfigurationAndVariableIMP original = (MuseImageNamedWithConfigurationAndVariableIMP)MuseOrigSystemImageNamedWithConfigurationVariableValue;
    UIImage *image = original(self, _cmd, name, configuration, variableValue);
    BOOL originalWasNil = image == nil;
    BOOL fallbackUsed = originalWasNil && name.length > 0;
    NSString *mappedName = fallbackUsed ? MuseFallbackSymbolName(name) : nil;
    if (!mappedName) fallbackUsed = NO;
    if (fallbackUsed) image = original(self, _cmd, mappedName, configuration, variableValue);
    MuseLogImageCall(@"systemImageNamed:withConfiguration:variableValue:", name, originalWasNil ? nil : image, fallbackUsed, mappedName);
    return image;
}

static UIImage *MusePrivateSystemImageNamed(id self, SEL _cmd, NSString *name) {
    MuseImageNamedIMP original = (MuseImageNamedIMP)MuseOrigPrivateSystemImageNamed;
    UIImage *image = original(self, _cmd, name);
    BOOL originalWasNil = image == nil;
    BOOL fallbackUsed = originalWasNil && name.length > 0;
    NSString *mappedName = fallbackUsed ? MuseFallbackSymbolName(name) : nil;
    if (!mappedName) fallbackUsed = NO;
    if (fallbackUsed) image = original(self, _cmd, mappedName);
    MuseLogImageCall(@"_systemImageNamed:", name, originalWasNil ? nil : image, fallbackUsed, mappedName);
    return image;
}

static UIImage *MusePrivateSystemImageNamedWithConfiguration(id self, SEL _cmd, NSString *name, id configuration) {
    MuseImageNamedWithObjectIMP original = (MuseImageNamedWithObjectIMP)MuseOrigPrivateSystemImageNamedWithConfiguration;
    UIImage *image = original(self, _cmd, name, configuration);
    BOOL originalWasNil = image == nil;
    BOOL fallbackUsed = originalWasNil && name.length > 0;
    NSString *mappedName = fallbackUsed ? MuseFallbackSymbolName(name) : nil;
    if (!mappedName) fallbackUsed = NO;
    if (fallbackUsed) image = original(self, _cmd, mappedName, configuration);
    MuseLogImageCall(@"_systemImageNamed:withConfiguration:", name, originalWasNil ? nil : image, fallbackUsed, mappedName);
    return image;
}

// imageNamed is intentionally log-only: v2 records whether Muse uses the
// asset catalog path without changing its result.
static UIImage *MuseImageNamed(id self, SEL _cmd, NSString *name) {
    UIImage *image = ((MuseImageNamedIMP)MuseOrigImageNamed)(self, _cmd, name);
    MuseLogImageCall(@"imageNamed:", name, image, NO, nil);
    return image;
}

static UIImage *MuseImageNamedInBundleWithConfiguration(id self, SEL _cmd, NSString *name, NSBundle *bundle, id configuration) {
    UIImage *image = ((MuseImageNamedInBundleWithConfigurationIMP)MuseOrigImageNamedInBundleWithConfiguration)(self, _cmd, name, bundle, configuration);
    MuseLogImageCall(@"imageNamed:inBundle:withConfiguration:", name, image, NO, nil);
    return image;
}

static UIImage *MusePrivateImageNamed(id self, SEL _cmd, NSString *name) {
    UIImage *image = ((MuseImageNamedIMP)MuseOrigPrivateImageNamed)(self, _cmd, name);
    MuseLogImageCall(@"_imageNamed:", name, image, NO, nil);
    return image;
}

typedef struct {
    const char *selectorName;
    IMP replacement;
    IMP *original;
} MuseHookCandidate;

static const MuseHookCandidate MuseHookCandidates[] = {
    { "systemImageNamed:", (IMP)MuseSystemImageNamed, &MuseOrigSystemImageNamed },
    { "systemImageNamed:withConfiguration:", (IMP)MuseSystemImageNamedWithConfiguration, &MuseOrigSystemImageNamedWithConfiguration },
    { "systemImageNamed:compatibleWithTraitCollection:", (IMP)MuseSystemImageNamedCompatibleWithTraitCollection, &MuseOrigSystemImageNamedCompatibleWithTraitCollection },
    { "systemImageNamed:variableValue:withConfiguration:", (IMP)MuseSystemImageNamedVariableValueWithConfiguration, &MuseOrigSystemImageNamedVariableValueWithConfiguration },
    { "systemImageNamed:withConfiguration:variableValue:", (IMP)MuseSystemImageNamedWithConfigurationVariableValue, &MuseOrigSystemImageNamedWithConfigurationVariableValue },
    { "_systemImageNamed:", (IMP)MusePrivateSystemImageNamed, &MuseOrigPrivateSystemImageNamed },
    { "_systemImageNamed:withConfiguration:", (IMP)MusePrivateSystemImageNamedWithConfiguration, &MuseOrigPrivateSystemImageNamedWithConfiguration },
    { "imageNamed:", (IMP)MuseImageNamed, &MuseOrigImageNamed },
    { "imageNamed:inBundle:withConfiguration:", (IMP)MuseImageNamedInBundleWithConfiguration, &MuseOrigImageNamedInBundleWithConfiguration },
    { "_imageNamed:", (IMP)MusePrivateImageNamed, &MuseOrigPrivateImageNamed },
};

static void MuseInstallHook(Class imageClass, const MuseHookCandidate *candidate) {
    SEL selector = sel_registerName(candidate->selectorName);
    Method method = imageClass ? class_getClassMethod(imageClass, selector) : NULL;
    if (!method) {
        MuseLog(YES, @"candidate selector=%s found=NO swizzled=NO skipped=yes", candidate->selectorName);
        return;
    }

    IMP current = method_getImplementation(method);
    if (!current) {
        MuseLog(YES, @"candidate selector=%s found=YES swizzled=NO skipped=yes reason=no-original-IMP", candidate->selectorName);
        return;
    }

    // Store the original before installing the replacement so a concurrent
    // call can never enter the replacement with a NULL original IMP.
    *candidate->original = current;
    IMP previous = method_setImplementation(method, candidate->replacement);
    if (!previous) {
        method_setImplementation(method, current);
        *candidate->original = NULL;
        MuseLog(YES, @"candidate selector=%s found=YES swizzled=NO skipped=yes reason=install-failed", candidate->selectorName);
        return;
    }
    *candidate->original = previous;
    MuseLog(YES, @"candidate selector=%s found=YES swizzled=YES skipped=no", candidate->selectorName);
}

static void MuseReportSkippedHooks(Class imageClass) {
    for (NSUInteger index = 0; index < sizeof(MuseHookCandidates) / sizeof(MuseHookCandidates[0]); index++) {
        const MuseHookCandidate *candidate = &MuseHookCandidates[index];
        SEL selector = sel_registerName(candidate->selectorName);
        BOOL found = imageClass && class_getClassMethod(imageClass, selector) != NULL;
        MuseLog(YES, @"candidate selector=%s found=%@ swizzled=NO skipped=yes reason=bundle-guard",
                candidate->selectorName, found ? @"YES" : @"NO");
    }
}

__attribute__((constructor))
static void MuseSFCompatInit(void) {
    NSString *bundleIdentifier = [[NSBundle mainBundle] bundleIdentifier];
    NSProcessInfo *processInfo = [NSProcessInfo processInfo];
    MuseLog(YES, @"MuseSFCompat v5 build=diagnostic-5");
    MuseLog(YES, @"hostBundleID=%@ processName=%@ iOS=%@",
            bundleIdentifier ?: @"(null)",
            processInfo.processName ?: @"(null)",
            processInfo.operatingSystemVersionString ?: @"(null)");

    Class imageClass = objc_getClass("UIImage");
    if (![bundleIdentifier isEqualToString:@"net.whatsapp.WhatsApp"] &&
        ![bundleIdentifier isEqualToString:@"net.whatsapp.WhatsAppSMB"] &&
        ![bundleIdentifier isEqualToString:@"com.facebook.hatch"]) {
        MuseLog(YES, @"bundle guard mismatch; swizzling skipped");
        MuseReportSkippedHooks(imageClass);
        return;
    }

    for (NSUInteger index = 0; index < sizeof(MuseHookCandidates) / sizeof(MuseHookCandidates[0]); index++) {
        MuseInstallHook(imageClass, &MuseHookCandidates[index]);
    }
}
