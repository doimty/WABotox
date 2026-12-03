# WABotox

Keeps WhatsApp / WhatsApp Business running on an iOS version Meta no longer supports, by making
the app see and report a newer OS and by disabling the expired-build lockout.

Fork of [0xkuj/WABotox](https://github.com/0xkuj/WABotox), continued as 1.1.0.

## What was still broken in 1.0.x

The 1.0.x tweak hooks were pinned to fixed class names:

```objc
WABSwap("WARootViewController", "showWarningIfBuildExpiredFrom:", NO, noop1);
```

When a selector moves to another class (WhatsApp re-homes these managers every few releases),
`WABSwap` returns `NO` and the tweak silently does nothing — no log, no failure, the nag stays.
Three other gaps:

1. **Swift `#available()` never reaches `NSProcessInfo`.** It lands in dyld's
   `_availability_version_check`, which 1.0.x deliberately left truthful, so a Swift-side
   "iOS too old" gate kept firing while Objective-C code saw the spoofed version.
2. **Expiration data is read through more than `-objectForKey:`** — `stringForKey:`,
   `dictionaryForKey:`, `boolForKey:` and `CFPreferencesCopyAppValue` all bypassed the hook.
3. **Nothing was observable.** There was no way to tell "tweak not loaded" from "hook missed".

## 1.1.1

1.1.0 called `objc_getClassList()` from `%ctor`. That realises every class in the process while
dyld is still running initializers; WhatsApp's Swift singleton metadata is not ready that early and
the app died with `EXC_BAD_ACCESS at pc=0` inside `realizeAllClasses`. 1.1.1 enumerates classes per
image (`objc_copyClassNamesForImage`, app bundle only) and only after launch.

## 1.1.0 changes

- Class-agnostic hook sweep: every loaded class is scanned by selector name for
  `*BuildExpired*`, `*ExpiredBuild*`, `*OSVersionCompatible*`, `*OSCompatible*`, `*OSDeprecat*`,
  `*DeprecationBanner*`, `*SupportedOSVersion*`, plus the explicit state-machine selectors.
  The sweep runs at load and again at 1 s / 2 s / 3 s after launch to catch late classes.
- Kill decisions follow the method's own return type (`BOOL`/`char` → `NO`, `void` → no-op),
  so a renamed signature cannot turn a hook into a crash.
- `_availability_version_check` (dyld) is answered for app-bundle callers only, capped at
  **iOS 15.5** by default: `#available(iOS 15.5, *)` passes, `#available(iOS 18, *)` stays false.
  Cap is a build flag (`WAB_AVAIL_CAP_MAJOR/MINOR`), not a hardcode.
- Reporting setters (`setOsVersion:`, `setOsBuildNumber:`) are found by class keyword
  (`UserAgent`, `ClientPayload`, `ClientInfo`, `DeviceInfo`, `AppInfo`) instead of exact names.
- Preferences: all `NSUserDefaults` getters plus `CFPreferencesCopyAppValue` drop any key
  matching the expiration family, not just `appExpirationDeviceDateFromServer`.
- Alert-level fallback: a presented `UIAlertController` (or any view controller whose class name
  contains `Expired`/`Deprecat`) whose title/message matches the deprecation wording is dropped,
  and the exact text is logged.
- Full diagnostic log (see below).

## Verify

After installing and relaunching WhatsApp, read:

```
/var/mobile/Containers/Data/Application/<WhatsApp-UUID>/Library/Caches/WABotox.log
```

Expected first lines:

```
---- WABotox 1.1.0 loaded (pid 1234) ----
bundle /private/var/containers/Bundle/Application/<UUID>/WhatsApp.app | real 15.1.1 -> reporting 27.2.1 (24B156), spoof 1
hook -[WARootViewController isBuildExpired]
...
sweep done: 14 hooks installed
```

* **No log file at all** → the tweak is not being injected (see RootHide below), nothing in the
  tweak can help.
* `hook ...` lines missing for the classes above → the sweep still ran; check the
  `skipped (return …)` lines.
* `suppressed expiration UI #1: …` lines contain the exact alert that was blocked. If the nag
  still appears and no line was written, the gate is server-side and outside the alert path —
  the reported OS version in the login payload is then the thing to look at.

### RootHide / roothide

On roothide, tweak injection is per-app. If WhatsApp is not enabled in
RootHide Manager → AppList, `WABotox.dylib` is never loaded and the log file will not exist.
Check `net.whatsapp.WhatsApp` in `/var/mobile/Library/RootHide/RootHideConfig.plist` and enable
the app, then relaunch WhatsApp.

## Build

Local:

```
export THEOS=~/theos
make package THEOS_PACKAGE_SCHEME=rootless FINALPACKAGE=1
```

CI: `.github/workflows/build.yml` builds a rootless arm64/arm64e deb on every push and uploads it
as an artifact.

Reported version can be overridden without touching sources:

```
make package THEOS_PACKAGE_SCHEME=rootless \
  WAB_VERSION=27.2.1 WAB_BUILD=24B156 WAB_DARWIN=27.2.0 WAB_CFNETWORK=3896.200.52
```

## Limits

- The expiration date itself is server-pushed. The tweak removes the client-side reaction, it does
  not change what the server sends.
- Availability is capped on purpose: claiming a newer OS than the cap would let the app enter
  branches that use APIs missing from the real iOS and crash.
- No warranty. Meta changes the client constantly; the log is what makes the next break findable.
