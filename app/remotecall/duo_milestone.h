#import <Foundation/Foundation.h>

#import "krw.h"

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT BOOL krw_duo_worker_io_quarantined(void);
FOUNDATION_EXPORT BOOL krw_duo_remote_call(krw_log_block_t _Nullable logger, NSError** error);

/// BLACKLIST//27: runs one RemoteCall session inside `processName` and, for
/// every path in `paths`, executes unlink(path) followed by mkdir(path, 0755)
/// in that process's own context — the Omega directory-replacement trick,
/// performed by the daemon that owns the file instead of by a sparse restore.
/// `results` receives, per path, an @{unlink, mkdir, access} NSNumber triple
/// holding the remote calls' signed return values. Returns YES when the
/// executor session ran to completion (per-file denial is reported through
/// `results`, not through this return value). KRW must already be initialized
/// and RCDemoResolveTarget() must have succeeded.
FOUNDATION_EXPORT BOOL krw_duo_wipe_remote(NSString* processName, NSArray<NSString*>* paths, NSMutableDictionary<NSString*, NSDictionary<NSString*, NSNumber*>*>* results, krw_log_block_t _Nullable logger, NSError** _Nullable error);

/// BLACKLIST//27 MIE ladder rung 0 inside a process: a RemoteCall session
/// that proves NO_PTRAUTH state delivery, the exception-port dance, clean
/// teardown, and rehearses the wipe primitives (remote malloc, setjmp
/// register-copy, libc path call) against a nonexistent path — without
/// touching any real file. On MIE
/// (A19) tier the wipe engine probes each candidate daemon with this before
/// attempting krw_duo_wipe_remote there — a process whose executor contract
/// is broken fails here, where the failure is diagnosable, instead of
/// mid-payload. Returns YES on a clean probe session.
FOUNDATION_EXPORT BOOL krw_duo_probe_remote(NSString* processName, krw_log_block_t _Nullable logger, NSError** _Nullable error);

NS_ASSUME_NONNULL_END
