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

## 1.2.4

Fixes a `WidgetExtension` crash on iOS 15.1.1 (`EXC_BAD_ACCESS` / `SIGBUS`, instruction abort at
`__memmove_chk+0`) caused by ElleKit's `MSHookFunction` shim while WABotox's `%ctor` inline-patched
`libsystem_c`. The tweak now rebinds the `sysctlbyname`, `sysctl` and `uname` imports in WhatsApp's
own images, avoiding inline patches to shared-cache code. As a side effect, CFNetwork's Darwin
version is no longer spoofed through `sysctl` / `uname`.

## 1.2.3

Fixes an occasional crash on iOS 15.1 (`EXC_CRASH` / `SIGABRT`, unrecognized selector) inside
WhatsApp's MetricKit subscriber, raised from `-[MXMetricManager _checkAndDeliverMetricReports]`.
The availability cap (15.5) is above the real OS, so WhatsApp's iOS 15.2+ MetricKit code runs and
calls APIs 15.1 lacks. While the real OS is below the cap, `-[MXMetricManager addSubscriber:]` is a
no-op inside WhatsApp, so no metric payload is delivered. This only affects WhatsApp's own
performance telemetry.

## 1.2.2

Root cause found from the 1.2.1 device log. WhatsApp pins `WAChatBar.bottom` to
`view.keyboardLayoutGuide.top` (required). On iOS 15 that guide comes back wrong after the chat view
leaves the window (opening the contact info page): on return its top is about 115 pt below the
screen, so the bar is laid out at y = 926 on a 926 pt screen. It is not hidden or detached, it is
off screen; with the keyboard up it ends up behind the keyboard, which reads as a blank bar.

On real iOS < 16 the tweak now replaces that single constraint with a tweak-owned layout guide
(`WABKeyboardGuide`, height = max(keyboard overlap, bottom safe area)) driven by
`UIKeyboardWillChangeFrame` / `UIKeyboardWillHide`, animated with the keyboard's own curve. It is
installed the first time a chat appears and re-checked on every return. iOS 16+ is untouched.
1.2.1's diagnostics stay behind `WAB_DEBUG=1`; the iOS 26 version-check experiment is removed
(the log showed WhatsApp never asks `isOperatingSystemAtLeastVersion:` for 16+).

## 1.2.0

Rewrite of the `WAChatBar` recovery. `WAChatBar` is a `WADraggableInputView`: WhatsApp moves it
itself from its own keyboard observer (`bottomInset`, `keyboardState`) through its own constraints.
1.1.6-1.1.9 re-added a detached bar with tweak-owned Auto Layout pins and a temporary focus cycle,
so two layout systems fought over the bar and opening the keyboard left a blank input bar.

1.2.0 removes the tweak pins, the temporary focus and the `setHidden:` override. While the chat is
healthy (and again when leaving it) the tweak records the bar's parent, z-order and the exact
`NSLayoutConstraint` objects WhatsApp attached to it. On return, if the bar was detached, it is put
back in the same parent and those same constraints are reactivated, so WhatsApp's own keyboard code
keeps driving them. Then WhatsApp is asked to recompute width, bottom inset and height.

On device: open a contact's info page and return, with and without the keyboard used before. The
bar should stay, and tapping it should raise the keyboard with the bar on top, not blank. With
`WAB_DEBUG=1`, look for `chat bar: snapshot` and `chat bar: remounted ... constraints=N/M`.

## 1.1.9

Restore the 1.1.7 safe-area bottom pin at priority 749. Raise the `WAChatBar` bottom limit
(`bottom <= keyboardLayoutGuide.topAnchor`) from 750 to 751 so it wins over a competing
priority-750 bottom pin while still yielding to required constraints.

On device, return from a profile with the keyboard closed and check that the bar stays visible.
Tap the input field, switch keyboards and drag the keyboard down. Check that the bar follows
the keyboard and returns to the safe-area bottom without a gap.

## 1.1.8

Tying the remounted `WAChatBar` only to `keyboardLayoutGuide.topAnchor` regressed bar
visibility on device even with the keyboard closed.

## 1.1.7

When a chat appears, check its current `WAChatBar` on the main queue at 0, 100, 300 and 600 ms.
If the bar has no parent or is outside the chat's view hierarchy, add it back to the chat view.
Ask WhatsApp to recalculate the layout first. Fallback constraints pin the bar to both sides and
the safe-area bottom, using its intrinsic height, frame or last known height. They yield to native
constraints and allow the bar to move above the keyboard.

Ignore `setHidden:YES` only for the current bar while its chat is visible. Leaving the chat records
the height and cancels pending checks. On return, if the keyboard is hidden and no responder has
focus, briefly focus `composerView.textView` to trigger keyboard layout. Release that focus on the
next main-queue turn or when leaving the chat, whichever comes first. This happens at most once
per return. Recovery leaves existing focus and private Swift `visibilityState` fields alone.

On device, open the profile and return directly, then repeat after using the keyboard. Check that
the bar stays visible in both cases, a closed keyboard stays closed, and leaving again immediately
does not bring the bar or keyboard onto the next page. With `WAB_DEBUG=1`, `chat bar:` lines show
layout, suppressed hides and temporary focus changes.

## 1.1.6

Restore `WAChatBar` visibility and layout when returning to a chat without changing keyboard focus.

## 1.1.5

1.1.4 crashed when tapping the attachment button: `EXC_BREAKPOINT (brk #1)` at
`CFPreferencesCopyAppValue + 0`, reached from UIKit's keyboard dock → dictation check →
`AFPreferences`. The entry of that shared-cache function had been patched by the tweak's own
`MSHookFunction`, and the breakpoint-style trampoline was no longer serviced. The
`CFPreferencesCopyAppValue` hook is removed; the `NSUserDefaults` hooks, the expired-build state
machine and the `WAIsAfterDeprecatedPlatformCutoffDate` hook still remove the "update iOS" gate.

## 1.1.2

1.1.1 still crashed, two seconds after launch: `WABotox+0x81ac → objc_getClass → look_up_class →
Swift metadata initialisation → EXC_BAD_ACCESS (pc=0)`. Moving the sweep out of dyld init did not
help, because `objc_getClass(name)` still **realises** the class, and realising a Swift class runs
its metadata initialiser. WhatsApp contains Swift classes the app itself never touches on an old
iOS, because their superclass or field types live in symbols that only exist on newer iOS (weak
imports are NULL there). Realising one of those jumps to address 0.

1.1.2 reads `__objc_classlist` of each app image directly and never makes the runtime realise a
Swift class: already-realised classes are inspected, unrealised plain Objective-C classes are
realised (no Swift code runs), unrealised Swift classes are skipped until the app realises them
itself. The explicit hooks resolve their class names the same way. CI fails if the dylib links
`objc_copyClassNamesForImage` or `objc_getClassList`.

Packaging is back to the native **roothide** format: built on `macos-15` with pinned roothide Theos,
`arm64 + arm64e`, `Architecture: iphoneos-arm64e`, payload at `/Library/MobileSubstrate/...`
(no `/var/jb`). CI verifies all of that before uploading.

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
- Preferences: all `NSUserDefaults` getters drop any key
  matching the expiration family, not just `appExpirationDeviceDateFromServer`.
- Alert-level fallback: a presented `UIAlertController` (or any view controller whose class name
  contains `Expired`/`Deprecat`) whose title/message matches the deprecation wording is dropped,
  and the exact text is logged.
- Optional diagnostic log, off by default (see below).

## Verify

Release builds write no log. For debugging, build with `make package WAB_DEBUG=1`, relaunch WhatsApp and read:

```
/var/mobile/Containers/Data/Application/<WhatsApp-UUID>/Library/Caches/WABotox.log
```

Expected first lines:

```
---- WABotox 1.1.9 loaded (pid 1234) ----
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
