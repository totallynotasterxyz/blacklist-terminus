#import "wipe_engine.h"

NS_ASSUME_NONNULL_BEGIN

/// BLACKLIST//27 primary path (after krw_init + RCDemoResolveTarget):
/// sandbox-token escape + verified APFS inode writes, using only Terminus
/// kernel R/W — no RemoteCall, no forged thread state in any daemon.
/// Method after the Cyanide/Terminus sandbox_token approach (GPL-3.0,
/// credited in BLACKLIST27.md): clear the path length of our own consumed
/// sandbox extension record so libsandbox will issue read-write tokens for
/// "/" and "/private/var", then chown/chmod target inodes through their
/// fsnodes (each write proven against lstat), then plain unlink+mkdir.
///
/// Returns YES when root tokens are held and /private/var is reachable.
/// KRW must already be active. Fail-closed: any layout mismatch aborts
/// before a single write. Stage lines go to `event` (may be nil).
FOUNDATION_EXPORT BOOL BLAPFSPrepare(BLWipeEventBlock _Nullable event);

/// Tombstones one database file: saves parent ownership, chowns/chmods the
/// file and parent to this process's uid/gid, unlinks the file, creates a
/// directory at its path, restores the parent, and verifies the directory
/// with lstat. Returns YES only when the path is verifiably a directory
/// afterward. `detailOut` (nullable) receives the human-readable outcome.
FOUNDATION_EXPORT BOOL BLAPFSWipePath(NSString* path, BLWipeEventBlock _Nullable event, NSString* _Nullable* _Nullable detailOut);

NS_ASSUME_NONNULL_END
