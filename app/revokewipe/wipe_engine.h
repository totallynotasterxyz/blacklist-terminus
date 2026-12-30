#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// BLACKLIST//27 event stream. Events are dictionaries:
///   @{type:@"log",    line:<NSString>}                  — one console line
///   @{type:@"target", path:<NSString>, state:<NSString>, detail:<NSString>}
/// target states: @"running", @"dead", @"denied", @"failed"
typedef void (^BLWipeEventBlock)(NSDictionary<NSString*, id>* event);

/// The revoke ledger: one dictionary per database Omega used to annihilate,
/// with keys path / owner / note. Single source of truth shared by the UI
/// and the engine, so what the ledger shows is exactly what gets wiped.
FOUNDATION_EXPORT NSArray<NSDictionary<NSString*, NSString*>*>* BLTargetLedger(void);

/// Runs the full wipe on a background queue:
///   1. OS gate — Terminus only exists on iOS 27.0–27.2.1.
///   2. Jailed in-process attempt (usually EPERM under the sandbox; reported
///      honestly per target and never counted as success unless it worked).
///   3. krw_init + RemoteCall layout resolution (Terminus).
///   4. Per target: RemoteCall unlink+mkdir inside its owning daemon
///      (trustd / misagent), falling back to installd, then SpringBoard.
/// `completion` receives YES only if every target ended DEAD and the KRW
/// session deinitialized cleanly. Events fire on the background queue.
FOUNDATION_EXPORT void BlacklistRunWipe(BLWipeEventBlock _Nullable event, void (^completion)(BOOL passed));

NS_ASSUME_NONNULL_END
