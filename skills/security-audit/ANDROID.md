# Android Application and Framework Hunting

#### When to use this file

Reach for this file when the target is an Android app, SDK, AAR library, custom ROM service, or hybrid app shipping an `AndroidManifest.xml`, Gradle Android build, Kotlin/Java components (`Activity`, `Service`, `BroadcastReceiver`, `ContentProvider`, `WebView`), JNI libraries, or Binder/AIDL interfaces.

Use `DESKTOP-MOBILE-AND-LOCAL-IPC.md` for general cross-platform mobile and IPC concepts, `CLIENT-SIDE.md` for browser-side WebView JavaScript flaws, and `MEMORY-SAFETY-AND-BINARY.md` for native JNI/NDK memory safety. This companion focuses on Android's component permission model, `Intent` and `PendingIntent` mediation, `ContentProvider` URI grants, and Android packaging/runtime boundaries.

## Core discipline (include in every agent prompt for this domain)

```
- Android's primary local trust boundary is the app UID sandbox. Two threats dominate: (1) any same-device app with no special permissions sending crafted Intents, binding to services, or querying providers, and (2) remote/network content reaching a WebView, deep link, or Intent parser.
- Determine effective export status from the merged manifest rules and `targetSdkVersion`: a component with an `<intent-filter>` was implicitly exported on older targets, and explicit `android:exported="true"` exposes it unless guarded by a `signature`-level (or higher) `android:permission`.
- Never trust `Intent` extras, action strings, data URIs, or `getCallingPackage()` when a `BroadcastReceiver`, `Activity` (outside `startActivityForResult` / `getCallingActivity()`), or unverified `Binder` call is the entry point.
- Classify as `confirmed` when manifest/source configuration and bounded local or unit/emulator checks establish component reachability and impact. Use `needs_validation` when Gradle flavor manifest merging, signing-certificate sharing (`signature` permissions), or OEM/ROM policy is outside the repository.
```

## Exported component and Intent mediation attack classes (subagent_type: `general`)

**Intent redirection and embedded-Intent launch (`startActivity` / `startService` / `sendBroadcast` proxy)**
An exported `Activity`, `Service`, or `BroadcastReceiver` extracts a nested `Intent` (or component/URI fields used to build one) from incoming extras (`getParcelableExtra`, `Intent.parseUri`) and launches it with the victim app's identity. A third-party app can use this proxy to launch non-exported internal components or attach `FLAG_GRANT_READ_URI_PERMISSION` / `FLAG_GRANT_WRITE_URI_PERMISSION` targeting the app's private `ContentProvider` or `FileProvider`.

**Mutable or implicit `PendingIntent` hijacking**
The app creates a `PendingIntent` with an implicit base `Intent` (no explicit `ComponentName`/`setPackage`) or with `FLAG_MUTABLE` when passed to notifications, app widgets, alarms, or external apps/SDKs, allowing a recipient or intercepting app to fill in the target component, data URI, or clipData and execute actions or steal URI permissions under the creator app's UID.

**Unprotected `BroadcastReceiver` and sticky/implicit broadcast spoofing or leakage**
A dynamically registered receiver omits `RECEIVER_NOT_EXPORTED` (on targets where export defaults to accessible) or a manifest receiver is exported without a `signature` permission, accepting spoofed system/app actions; conversely, `sendBroadcast()` without an explicit package or permission leaks sensitive extras or tokens to any app listening for the action.

**Deep-link and `android:autoVerify` App Links hijack or parameter injection**
Browsable activities (`android.intent.action.VIEW` with `CATEGORY_BROWSABLE`) accept `http`/`https` or custom schemes without verified App Links (`autoVerify="true"` backed by `assetlinks.json`), or trust `intent.getData()` query/path parameters to load arbitrary URLs in an authenticated `WebView`, send OAuth codes/tokens to attacker-controlled callbacks, or trigger state-changing navigation without user confirmation.

## `ContentProvider`, `FileProvider`, and local storage attack classes (subagent_type: `general`)

**`ContentProvider` SQL injection, path traversal, and permission gaps**
An exported or grant-enabled `ContentProvider` concatenates `projection`, `selection`, or `sortOrder` into raw SQLite queries, or resolves `uri.getPath()` / `getLastPathSegment()` in `openFile()` without canonical `File.getCanonicalPath()` containment checks under the intended root directory. Also check `android:grantUriPermissions="true"` combined with overly broad `<grant-uri-permission pathPrefix="/" />` and split `android:readPermission` / `android:writePermission` misconfigurations.

**Over-broad `FileProvider` roots (`<root-path>` or `<files-path path="." />`)**
`file_paths.xml` exposes the entire app data directory, external storage, or filesystem root (`<root-path>`), so any Intent redirection or temporary URI grant allows a caller to read/overwrite SharedPreferences, SQLite databases, WebView cookies, or native libraries.

**Insecure dynamic code loading and writable DEX/native library paths**
`DexClassLoader`, `PathClassLoader`, `InMemoryDexClassLoader`, `System.load`, or plugin/updater frameworks load code from external storage, world-writable directories, or unverified downloaded archives, or extract ZIP/APK entries without Zip-Slip (`..`) path validation before loading.

## WebView, Binder, and task-state attack classes (subagent_type: `general`)

**Android `WebView` bridge, file/content access, and `loadUrl` / `evaluateJavascript` sinks**
A `WebView` with `addJavascriptInterface` loads untrusted HTTP/HTTPS URLs, deep-link targets, or third-party frames without strict origin allowlisting in `shouldOverrideUrlLoading` / `WebViewClient`; or enables `setAllowFileAccessFromFileURLs` / `setAllowUniversalAccessFromFileURLs` while reachable via `file://` or attacker-influenced local HTML.

**AIDL / `Binder` service missing caller UID/permission enforcement**
An exported `Service` returning an `IBinder` (AIDL stub or `Messenger`) handles privileged IPC methods without checking `Binder.getCallingUid()`, `checkCallingPermission()`, or package-signature verification inside each transact/handler method (checking only in `onBind()` is insufficient when a bound connection is shared or re-used across callers).

**Task hijacking (`taskAffinity` / `launchMode`) and tapjacking / insecure screen state**
Sensitive authentication, payment, or permission-grant activities set a custom `android:taskAffinity` with `singleTask` launch mode that another app can pre-populate on the back stack, or lack overlay/obscured-touch filtering (`setFilterTouchesWhenObscured` / `HIDE_OVERLAY_WINDOWS`) and `FLAG_SECURE` where credential or seed-phrase material is displayed.

## Universal moves (apply across the above)

- Build a complete component inventory from `AndroidManifest.xml` (and build variants) plus dynamic `registerReceiver` calls: list every `Activity`, `Service`, `BroadcastReceiver`, and `ContentProvider`, its effective `exported` boolean, its required `permission`, its `<intent-filter>` schemes/actions, and the first method that reads incoming `Intent`/`Uri`/`Bundle` data.
- Trace every `getIntent()`, `getParcelableExtra()`, `getData()`, `parseUri()`, and `openFile()` call to its sink (`startActivity`, `WebView.loadUrl`, `File(...)`, `rawQuery`, or state mutation).
- Inspect `res/xml/file_paths.xml`, `res/xml/network_security_config.xml` (cleartext traffic or custom trust anchors enabled outside debug builds), and `android:allowBackup` / `fullBackupContent` / `dataExtractionRules` for sensitive credential stores.

## Validation rules (apply before reporting ANY finding here)

1. Name the attacking caller (for example, unprivileged third-party app on the same device or malicious web origin via `CATEGORY_BROWSABLE`), the target component, its effective export and permission state, the controlled `Intent`/`Uri`/`Binder` input, and the resulting cross-sandbox disclosure or action.
2. Check `minSdkVersion` and `targetSdkVersion` in Gradle files before claiming behavior that modern Android blocks by default (such as implicit export on Android 12+, `file://` `FileUriExposedException` on Android 7+, or cleartext traffic disabled by default on Android 9+).
3. For Intent redirection + `FileProvider` chains, verify both that the proxy forwards URI grant flags (or attacker-controlled `Intent` flags/data) and that the target `ContentProvider` has `grantUriPermissions="true"` covering the sensitive path.
4. Use `needs_validation` when merged manifest attributes, library AAR manifests, signing-key relationships, or runtime MDM/OEM policies are not present in the repository.
5. Return `confirmed` only with a complete source/manifest trace and bounded local validation. Return `needs_validation` with the exact merged-manifest or device-runtime check required.

