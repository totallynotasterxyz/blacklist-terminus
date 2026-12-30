#import "wipe_engine.h"

#import "apfs_wipe.h"
#import "demo_target.h"
#import "krw.h"
#import "remotecall/duo_milestone.h"

#import <errno.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <unistd.h>

/* The ledger Omega annihilated from a sparse restore, mapped to the daemon
 * that owns each database on a stock system:
 *   /var/db/MobileIdentityData/*        -> misagent (Managed Identity)
 *   /var/protected/trustd/valid.sqlite3* -> trustd (certificate validity)
 * installd and SpringBoard are fallbacks: installd is root and consults the
 * same revocation state, SpringBoard is the process Terminus's RemoteCall
 * was proven against. A fallback is only tried when the owning process is
 * absent or its session fails, never to fake a result. */
NSArray<NSDictionary<NSString*, NSString*>*>* BLTargetLedger(void) {
    return @[
        @{@"path" : @"/var/db/MobileIdentityData/Rejections.plist", @"owner" : @"misagent", @"note" : @"app rejections"},
        @{@"path" : @"/var/db/MobileIdentityData/AuthListBannedUpps.plist", @"owner" : @"misagent", @"note" : @"banned enterprise apps"},
        @{@"path" : @"/var/db/MobileIdentityData/AuthListBannedCdHashes.plist", @"owner" : @"misagent", @"note" : @"banned code hashes"},
        @{@"path" : @"/var/protected/trustd/valid.sqlite3", @"owner" : @"trustd", @"note" : @"certificate validity"},
        @{@"path" : @"/var/protected/trustd/valid.sqlite3-wal", @"owner" : @"trustd", @"note" : @"validity journal"},
        @{@"path" : @"/var/protected/trustd/valid.sqlite3-shm", @"owner" : @"trustd", @"note" : @"validity wal index"},
    ];
}

/* A19/A19 Pro (iPhone 17 family, iPhone18,*) and later (iPhone19,*) are the
 * MIE tier: synchronous EMTE allocation tagging in the kernel and 70+
 * userland processes. Terminus ships offset rows for these machines and
 * preserves 42-bit kernel pointer tags, but its RemoteCall executor was
 * documented as validated on pre-MIE hardware — so on this tier the app
 * says so out loud and the user climbs the ladder (KRW POC, then
 * REMOTECALL, then wipe) instead of discovering it mid-wipe. */
static NSString* BLMachineID(void) {
    struct utsname name;
    return uname(&name) == 0 ? [NSString stringWithUTF8String:name.machine] : @"unknown";
}

static BOOL BLIsMIETier(NSString* machine) {
    return [machine hasPrefix:@"iPhone18,"] || [machine hasPrefix:@"iPhone19,"];
}

static NSString* BLBuildID(void) {
    char buffer[64] = {0};
    size_t size = sizeof(buffer);
    return sysctlbyname("kern.osversion", buffer, &size, nil, 0) == 0 ? [NSString stringWithUTF8String:buffer] : @"unknown";
}

static void BLEmit(BLWipeEventBlock _Nullable event, NSString* type, NSString* _Nullable path, NSString* _Nullable state, NSString* line) {
    if (!event) return;
    NSMutableDictionary<NSString*, id>* dict = [@{@"type" : type, @"line" : line} mutableCopy];
    if (path) dict[@"path"] = path;
    if (state) dict[@"state"] = state;
    event(dict);
}

static NSString* BLTargetState(BLWipeEventBlock _Nullable event, NSString* path, NSString* state, NSString* detail) {
    BLEmit(event, @"target", path, state, detail);
    return state;
}

void BlacklistRunWipe(BLWipeEventBlock _Nullable event, void (^completion)(BOOL passed)) {
    void (^finish)(BOOL) = [completion copy];
    BLWipeEventBlock emitEvent = [event copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
      NSArray<NSDictionary<NSString*, NSString*>*>* ledger = BLTargetLedger();
      NSMutableSet<NSString*>* dead = [NSMutableSet set];
      BOOL aborted = NO;

      // 1. OS gate. Terminus's ANE bug is fixed in 27.3; earlier majors never had it.
      NSOperatingSystemVersion version = NSProcessInfo.processInfo.operatingSystemVersion;
      if (version.majorVersion != 27 || version.minorVersion > 2) {
          BLEmit(emitEvent, @"log", nil, nil,
                 [NSString stringWithFormat:@"unsupported OS %ld.%ld.%ld — Terminus covers 27.0–27.2.1 only", (long)version.majorVersion,
                                            (long)version.minorVersion, (long)version.patchVersion]);
          finish(NO);
          return;
      }
      NSString* machine = BLMachineID();
      BLEmit(emitEvent, @"log", nil, nil,
             [NSString stringWithFormat:@"BL27 begin · iOS %ld.%ld.%ld (%@) · %@ · %lu targets", (long)version.majorVersion, (long)version.minorVersion,
                                        (long)version.patchVersion, BLBuildID(), machine, (unsigned long)ledger.count]);
      if (BLIsMIETier(machine)) {
          BLEmit(emitEvent, @"log", nil, nil,
                 @"MIE tier (A19-class EMTE tagging): primitive proven on pre-MIE hardware, executor unproven here — if KRW POC passed but this dies, the executor is the broken layer, not the ledger.");
      }

      // 2. Jailed attempt. Under the app sandbox this is expected to be EPERM
      //    on every target; it is run anyway so the ledger tells the truth
      //    even on a future configuration where it succeeds.
      for (NSDictionary<NSString*, NSString*>* target in ledger) {
          NSString* path = target[@"path"];
          int unlinkResult = unlink(path.UTF8String);
          int unlinkErrno = unlinkResult ? errno : 0;
          int mkdirResult = mkdir(path.UTF8String, 0755);
          int mkdirErrno = mkdirResult ? errno : 0;
          if (mkdirResult == 0) {
              [dead addObject:path];
              BLTargetState(emitEvent, path, @"dead", [NSString stringWithFormat:@"jailed unlink=%d mkdir=0", unlinkResult]);
          } else {
              BLTargetState(emitEvent, path, @"running",
                            [NSString stringWithFormat:@"jailed unlink=%d (%s) mkdir=%d (%s) — escalating via RemoteCall", unlinkResult,
                                                       unlinkErrno ? strerror(unlinkErrno) : "ok", mkdirResult,
                                                       mkdirErrno ? strerror(mkdirErrno) : "ok"]);
          }
      }
      if (dead.count == ledger.count) {
          BLEmit(emitEvent, @"log", nil, nil, @"jailed wipe already tombstoned every target");
          finish(YES);
          return;
      }

      // 3. Kernel session, exactly as the upstream demo drives it.
      int status = krw_init(^(NSString* line) { BLEmit(emitEvent, @"log", nil, nil, line); });
      if (status != KRWStatusOK) {
          BLEmit(emitEvent, @"log", nil, nil, [NSString stringWithFormat:@"krw_init failed: %@", krw_last_error()]);
          krw_deinit();
          finish(NO);
          return;
      }
      NSString* layoutError = nil;
      if (!RCDemoResolveTarget(&layoutError)) {
          BLEmit(emitEvent, @"log", nil, nil, [NSString stringWithFormat:@"RemoteCall layout resolution failed: %@", layoutError ?: @"unknown error"]);
          krw_deinit();
          finish(NO);
          return;
      }

      // 4. Primary path (KRW-only, no daemon execution): sandbox-token
      //    escape + verified APFS inode chown/chmod, then plain
      //    unlink+mkdir from this process. On the MIE tier this avoids the
      //    forged-thread-state executor inside tagged daemons entirely;
      //    the RemoteCall loop below remains as per-target fallback.
      BOOL apfsReady = BLAPFSPrepare(emitEvent);
      if (apfsReady) {
          for (NSDictionary<NSString*, NSString*>* target in ledger) {
              NSString* path = target[@"path"];
              if ([dead containsObject:path]) continue;
              BLTargetState(emitEvent, path, @"running", @"APFS inode path (token escape + verified chown/chmod)");
              NSString* detail = nil;
              if (BLAPFSWipePath(path, emitEvent, &detail)) {
                  [dead addObject:path];
                  BLTargetState(emitEvent, path, @"dead", detail ?: @"APFS tombstone verified");
              } else {
                  BLTargetState(emitEvent, path, @"running", [NSString stringWithFormat:@"APFS path failed (%@) — falling back to RemoteCall", detail ?: @"no detail"]);
              }
          }
      } else {
          BLEmit(emitEvent, @"log", nil, nil, @"APFS token escape unavailable — RemoteCall path only");
      }

      // 5. Per target, ask its owner (then fallbacks) to unlink+mkdir from
      //    inside its own process context, where DAC actually permits it.
      for (NSDictionary<NSString*, NSString*>* target in ledger) {
          NSString* path = target[@"path"];
          if ([dead containsObject:path]) continue;
          if (aborted) {
              BLTargetState(emitEvent, path, @"failed", @"aborted — an earlier RemoteCall session retained unsafe kernel state; reboot required");
              continue;
          }
          NSMutableArray<NSString*>* candidates = [NSMutableArray arrayWithObject:target[@"owner"]];
          for (NSString* fallback in @[@"installd", @"SpringBoard"]) {
              if (![candidates containsObject:fallback]) [candidates addObject:fallback];
          }
          BOOL resolved = NO;
          NSString* lastOutcome = @"no candidate process was reachable";
          for (NSString* candidate in candidates) {
              pid_t pid = RCDemoPIDForName(candidate.UTF8String);
              if (pid <= 0) {
                  lastOutcome = [NSString stringWithFormat:@"%@ not running", candidate];
                  continue;
              }
              BLTargetState(emitEvent, path, @"running", [NSString stringWithFormat:@"RemoteCall into %@ (pid %d)", candidate, pid]);
              if (BLIsMIETier(machine)) {
                  // MIE ladder (per candidate): prove the executor contract in
                  // this process with a getpid-only session before asking it
                  // to touch the filesystem. NO_PTRAUTH state delivery and
                  // EMTE tag behaviour are per-process unknowns on A19; a
                  // probe failure here is diagnosable, a mid-payload fault
                  // inside trustd may not be survivable.
                  NSError* probeError = nil;
                  BOOL probeOK = krw_duo_probe_remote(candidate, ^(NSString* line) { BLEmit(emitEvent, @"log", nil, nil, line); }, &probeError);
                  if (!probeOK) {
                      lastOutcome = [NSString stringWithFormat:@"%@ probe failed (executor/MIE layer): %@", candidate, probeError.localizedDescription ?: @"unknown error"];
                      BLEmit(emitEvent, @"log", nil, nil, lastOutcome);
                      if (krw_duo_worker_io_quarantined()) {
                          aborted = YES;
                          BLEmit(emitEvent, @"log", nil, nil, @"probe retained unsafe kernel state; reboot required before any retry");
                      }
                      continue;
                  }
                  BLEmit(emitEvent, @"log", nil, nil, [NSString stringWithFormat:@"%@ probe pass — executor contract holds in-process, wiping", candidate]);
              }
              NSMutableDictionary<NSString*, NSDictionary<NSString*, NSNumber*>*>* results = [NSMutableDictionary dictionary];
              NSError* remoteError = nil;
              BOOL sessionOK = krw_duo_wipe_remote(candidate, @[path], results, ^(NSString* line) { BLEmit(emitEvent, @"log", nil, nil, line); }, &remoteError);
              NSDictionary<NSString*, NSNumber*>* mine = results[path];
              if (mine) {
                  long long unlinkCode = mine[@"unlink"].longLongValue;
                  long long mkdirCode = mine[@"mkdir"].longLongValue;
                  long long accessCode = mine[@"access"].longLongValue;
                  lastOutcome = [NSString stringWithFormat:@"%@ unlink=%lld mkdir=%lld access=%lld", candidate, unlinkCode, mkdirCode, accessCode];
                  BLEmit(emitEvent, @"log", nil, nil, lastOutcome);
                  if (mkdirCode == 0) {
                      // A directory now sits where the database was; the
                      // owner daemon cannot recreate a file over it.
                      [dead addObject:path];
                      BLTargetState(emitEvent, path, @"dead", lastOutcome);
                      resolved = YES;
                      break;
                  }
              } else {
                  lastOutcome = [NSString stringWithFormat:@"%@ session failed: %@", candidate, remoteError.localizedDescription ?: @"unknown error"];
                  BLEmit(emitEvent, @"log", nil, nil, lastOutcome);
              }
              if (krw_duo_worker_io_quarantined()) {
                  aborted = YES;
                  BLEmit(emitEvent, @"log", nil, nil, @"RemoteCall retained unsafe kernel state; reboot required before any retry");
                  break;
              }
              if (!sessionOK) continue; // executor never ran: next candidate is a genuinely different context
              // Executor ran but the filesystem refused (still -1 after
              // mkdir): a different-uid candidate may still succeed, so fall
              // through the chain. Terminal state decided after the loop.
          }
          if (!resolved && ![dead containsObject:path]) {
              BLTargetState(emitEvent, path, aborted ? @"failed" : @"denied", lastOutcome);
          }
      }

      // 6. Teardown mirrors upstream: a quarantined session keeps its kernel
      //    state until reboot instead of risking a half-restored carrier.
      BOOL clean = YES;
      if (krw_duo_worker_io_quarantined()) {
          BLEmit(emitEvent, @"log", nil, nil, @"kernel carrier retained after quarantine — reboot before trusting this boot");
          clean = NO;
      } else if (krw_deinit() != KRWStatusOK) {
          BLEmit(emitEvent, @"log", nil, nil, [NSString stringWithFormat:@"krw_deinit failed: %@", krw_last_error()]);
          clean = NO;
      }
      BLEmit(emitEvent, @"log", nil, nil,
             [NSString stringWithFormat:@"BL27 end · tombstoned %lu/%lu · reboot to seal persistence and prove it", (unsigned long)dead.count,
                                        (unsigned long)ledger.count]);
      finish(clean && dead.count == ledger.count);
    });
}
