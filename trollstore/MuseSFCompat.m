/*
 * TrollFools injects this standalone dylib into Muse (com.facebook.hatch).
 * It is kept independent because a RootHide tweak cannot inject into the
 * TrollStore app, and the substrate path is unavailable there.
 */

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>

static IMP MuseOrigSystemImageNamed;
static IMP MuseOrigSystemImageNamedWithConfiguration;
static IMP MuseOrigSystemImageNamedWithConfigurationVariableValue;

typedef UIImage *(*MuseSystemImageNamedIMP)(id, SEL, NSString *);
typedef UIImage *(*MuseSystemImageNamedWithConfigurationIMP)(id, SEL, NSString *, UIImageSymbolConfiguration *);
typedef UIImage *(*MuseSystemImageNamedWithConfigurationVariableValueIMP)(id, SEL, NSString *, UIImageSymbolConfiguration *, double);

static UIImage *MuseSystemImageNamed(id self, SEL _cmd, NSString *name) {
    UIImage *image = ((MuseSystemImageNamedIMP)MuseOrigSystemImageNamed)(self, _cmd, name);
    if (image || name.length == 0) return image;

    NSLog(@"[MuseSFCompat] missing symbol %@", name);
    return ((MuseSystemImageNamedIMP)MuseOrigSystemImageNamed)(self, _cmd, @"creditcard");
}

static UIImage *MuseSystemImageNamedWithConfiguration(id self, SEL _cmd, NSString *name, UIImageSymbolConfiguration *configuration) {
    UIImage *image = ((MuseSystemImageNamedWithConfigurationIMP)MuseOrigSystemImageNamedWithConfiguration)(self, _cmd, name, configuration);
    if (image || name.length == 0) return image;

    NSLog(@"[MuseSFCompat] missing symbol %@", name);
    return ((MuseSystemImageNamedWithConfigurationIMP)MuseOrigSystemImageNamedWithConfiguration)(self, _cmd, @"creditcard", configuration);
}

static UIImage *MuseSystemImageNamedWithConfigurationVariableValue(id self, SEL _cmd, NSString *name, UIImageSymbolConfiguration *configuration, double variableValue) {
    UIImage *image = ((MuseSystemImageNamedWithConfigurationVariableValueIMP)MuseOrigSystemImageNamedWithConfigurationVariableValue)(self, _cmd, name, configuration, variableValue);
    if (image || name.length == 0) return image;

    NSLog(@"[MuseSFCompat] missing symbol %@", name);
    return ((MuseSystemImageNamedWithConfigurationVariableValueIMP)MuseOrigSystemImageNamedWithConfigurationVariableValue)(self, _cmd, @"creditcard", configuration, variableValue);
}

static void MuseInstallSwizzles(void) {
    Class imageClass = objc_getClass("UIImage");
    if (!imageClass) return;

    SEL namedSelector = sel_registerName("systemImageNamed:");
    Method namedMethod = class_getClassMethod(imageClass, namedSelector);
    if (namedMethod) {
        MuseOrigSystemImageNamed = method_getImplementation(namedMethod);
        if (MuseOrigSystemImageNamed) {
            method_setImplementation(namedMethod, (IMP)MuseSystemImageNamed);
        }
    }

    SEL configurationSelector = sel_registerName("systemImageNamed:withConfiguration:");
    Method configurationMethod = class_getClassMethod(imageClass, configurationSelector);
    if (configurationMethod) {
        MuseOrigSystemImageNamedWithConfiguration = method_getImplementation(configurationMethod);
        if (MuseOrigSystemImageNamedWithConfiguration) {
            method_setImplementation(configurationMethod, (IMP)MuseSystemImageNamedWithConfiguration);
        }
    }

    SEL variableValueSelector = sel_registerName("systemImageNamed:withConfiguration:variableValue:");
    Method variableValueMethod = class_getClassMethod(imageClass, variableValueSelector);
    if (variableValueMethod) {
        MuseOrigSystemImageNamedWithConfigurationVariableValue = method_getImplementation(variableValueMethod);
        if (MuseOrigSystemImageNamedWithConfigurationVariableValue) {
            method_setImplementation(variableValueMethod, (IMP)MuseSystemImageNamedWithConfigurationVariableValue);
        }
    }
}

__attribute__((constructor))
static void MuseSFCompatInit(void) {
    NSString *bundleIdentifier = [[NSBundle mainBundle] bundleIdentifier];
    if (![bundleIdentifier isEqualToString:@"com.facebook.hatch"]) return;

    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        MuseInstallSwizzles();
    });
}
