#import "apfs_wipe.h"

#import "demo_target.h"
#import "krw.h"

#import <dirent.h>
#import <dlfcn.h>
#import <sqlite3.h>
#import <errno.h>
#import <fcntl.h>
#import <limits.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <unistd.h>

/* Method after Cyanide's terminus_sbx.m (GPL-3.0, Terminus-derived;
 * upstream sandbox_token approach via FilzaJailed27) and the xnu-13432
 * (iOS 27) offset baseline in Cyanide's kexploit/offsets.m. Written for
 * this app's krw.h primitive (krw_kreadbuf / krw_kwrite64 exact stores).
 * Sandboxed tokens clear MAC only; DAC on root/_trustd-owned inodes is
 * handled by verified APFS fsnode owner/mode writes, never by guessing:
 * every fsnode is matched against lstat (ino/uid/gid/mode) — or, when
 * DAC blocks even lstat, proven by a namecache walk from the root vnode —
 * before a single byte is written. */

enum {
    BLProcProcROOffset = 0x18,
    BLProcPFdOffset = 0xd0,
    BLProcRoUcredOffset = 0x30,
    BLUcredCrLabelOffset = 0x78,
    BLLabelSandboxOffset = 0x10,
    BLSandboxExtensionSetOffset = 0x10,
    BLExtensionNextOffset = 0x00,
    BLExtensionTypeOffset = 0x36,
    BLExtensionPathOffset = 0x40,
    BLExtensionLengthOffset = 0x48,
    BLClassNodeNextOffset = 0x00,
    BLClassNodeListOffset = 0x08,
    BLFiledescOfilesOffset = 0x28,
    BLFileprocGlobOffset = 0x10,
    BLFileglobDataOffset = 0x38,
    BLVnodeNcChildrenOffset = 0x30,
    BLVnodeNameOffset = 0xb8,
    BLVnodeDataOffset = 0xe0,
    BLNamecacheVpOffset = 0x50,
    BLNamecacheNextOffset = 0x10,
    BLFsnodeInoOffset = 0x08,
    BLFsnodeOwnerOffset = 0x80,
    BLFsnodeModeOffset = 0x88,
    BLBucketCount = 9,
    BLMaxWalkSteps = 512,
};

static void BLAPFSLog(BLWipeEventBlock _Nullable event, NSString* line) {
    if (event) event(@{@"type" : @"log", @"line" : line});
}

static BOOL BLRead(uint64_t address, void* out, size_t size) {
    return address && out && size && krw_kreadbuf(address, out, size) == KRWStatusOK;
}

static BOOL BLReadPtrOrNull(uint64_t address, uint64_t* out) {
    uint64_t raw = 0;
    if (!BLRead(address, &raw, sizeof(raw))) return NO;
    if (!raw) {
        *out = 0;
        return YES;
    }
    uint64_t value = RCDemoPointerForAccess(raw);
    if (!RCDemoKernelPointer(value)) return NO;
    *out = value;
    return YES;
}

static BOOL BLReadPtr(uint64_t address, uint64_t* out) {
    return BLReadPtrOrNull(address, out) && *out != 0;
}

// MARK: - libsandbox symbols (resolved at runtime, no link dependency)

typedef char* (*BLIssueFileFn)(const char* extensionClass, const char* path, uint32_t flags);
typedef int64_t (*BLConsumeFn)(const char* token);
typedef int (*BLReleaseFn)(int64_t handle);

static BLIssueFileFn gIssueFile;
static BLConsumeFn gConsume;
static BLReleaseFn gRelease;
static BOOL gSymbolsTried;
static NSMutableArray<NSNumber*>* gHeldHandles;
static BOOL gEscaped;

static BOOL BLResolveSandboxSymbols(void) {
    if (gSymbolsTried) return gIssueFile && gConsume && gRelease;
    gSymbolsTried = YES;
    void* handle = dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_NOW);
    if (!handle) handle = RTLD_DEFAULT;
    gIssueFile = (BLIssueFileFn)dlsym(handle, "sandbox_extension_issue_file");
    gConsume = (BLConsumeFn)dlsym(handle, "sandbox_extension_consume");
    gRelease = (BLReleaseFn)dlsym(handle, "sandbox_extension_release");
    return gIssueFile && gConsume && gRelease;
}

static BOOL BLVerifyRootAccess(void) {
    DIR* dir = opendir("/private/var/db");
    if (!dir) dir = opendir("/private/var/db/com.apple.xpc.launchd");
    if (!dir) return NO;
    closedir(dir);
    return YES;
}

static NSString* BLBootSessionUUID(void) {
    char value[128] = {0};
    size_t size = sizeof(value);
    if (sysctlbyname("kern.bootsessionuuid", value, &size, nil, 0) != 0 || !value[0]) return nil;
    return [NSString stringWithUTF8String:value];
}

static BOOL BLConsumeTokens(NSDictionary<NSString*, NSString*>* tokens, NSMutableArray<NSNumber*>* _Nullable attemptHandles) {
    if (!tokens.count || !gConsume) return NO;
    BOOL any = NO;
    for (NSString* token in tokens.allValues) {
        int64_t handle = gConsume(token.UTF8String);
        if (handle >= 0) {
            if (!gHeldHandles) gHeldHandles = [NSMutableArray array];
            [gHeldHandles addObject:@(handle)];
            if (attemptHandles) [attemptHandles addObject:@(handle)];
            any = YES;
        }
    }
    return any;
}

static void BLReleaseAttemptHandles(NSArray<NSNumber*>* handles) {
    for (NSNumber* number in handles) {
        if (gRelease(number.longLongValue) == 0 && gHeldHandles) [gHeldHandles removeObject:number];
    }
}

static BOOL BLTryCachedTokens(BLWipeEventBlock _Nullable event) {
    NSDictionary<NSString*, id>* cache = [[NSUserDefaults standardUserDefaults] dictionaryForKey:@"BL27RootFileTokens"];
    NSString* boot = BLBootSessionUUID();
    NSDictionary<NSString*, NSString*>* tokens = [cache[@"tokens"] isKindOfClass:NSDictionary.class] ? (NSDictionary<NSString*, NSString*>*)cache[@"tokens"] : nil;
    if (!boot || ![cache[@"boot"] isEqual:boot] || !tokens.count) return NO;
    NSMutableArray<NSNumber*>* attempt = [NSMutableArray array];
    BOOL ok = BLConsumeTokens(tokens, attempt) && BLVerifyRootAccess();
    if (!ok) {
        BLReleaseAttemptHandles(attempt);
        [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"BL27RootFileTokens"];
        [[NSUserDefaults standardUserDefaults] synchronize];
        BLAPFSLog(event, @"APFS cached tokens did not restore access; cleared cache");
        return NO;
    }
    BLAPFSLog(event, @"APFS cached root tokens restored for this boot");
    return YES;
}

static BOOL BLFindOwnExtension(uint64_t set, const char* path, uint64_t* extensionOut) {
    const size_t wanted = strlen(path);
    for (unsigned bucket = 0; bucket < BLBucketCount; bucket++) {
        uint64_t node = 0;
        if (!BLReadPtrOrNull(set + 8ULL * bucket, &node)) return NO;
        for (unsigned step = 0; node && step < BLMaxWalkSteps; step++) {
            uint64_t extension = 0;
            if (!BLReadPtrOrNull(node + BLClassNodeListOffset, &extension)) return NO;
            for (unsigned inner = 0; extension && inner < BLMaxWalkSteps; inner++) {
                uint8_t type = 0xff;
                if (!BLRead(extension + BLExtensionTypeOffset, &type, 1)) return NO;
                if (type == 0) {
                    uint64_t rawPath = 0, length = 0;
                    if (!BLRead(extension + BLExtensionPathOffset, &rawPath, sizeof(rawPath)) ||
                        !BLRead(extension + BLExtensionLengthOffset, &length, sizeof(length)))
                        return NO;
                    if (length == wanted && wanted > 0 && wanted < PATH_MAX) {
                        char stored[PATH_MAX] = {0};
                        uint64_t cleanPath = RCDemoPointerForAccess(rawPath);
                        if (RCDemoKernelPointer(cleanPath) && BLRead(cleanPath, stored, wanted) && memcmp(stored, path, wanted) == 0) {
                            *extensionOut = extension;
                            return YES;
                        }
                    }
                }
                uint64_t next = 0;
                if (!BLReadPtrOrNull(extension + BLExtensionNextOffset, &next)) return NO;
                extension = next;
            }
            uint64_t nextNode = 0;
            if (!BLReadPtrOrNull(node + BLClassNodeNextOffset, &nextNode)) return NO;
            node = nextNode;
        }
    }
    return NO;
}

BOOL BLAPFSPrepare(BLWipeEventBlock _Nullable event) {
    if (gEscaped && BLVerifyRootAccess()) return YES;
    if (!BLResolveSandboxSymbols()) {
        BLAPFSLog(event, @"APFS sandbox symbols unavailable (libsystem_sandbox); token escape skipped");
        return NO;
    }
    if (BLTryCachedTokens(event)) {
        gEscaped = YES;
        return YES;
    }

    char resolved[PATH_MAX] = {0};
    NSString* temporary = [NSTemporaryDirectory() stringByStandardizingPath];
    const char* own = realpath(temporary.fileSystemRepresentation, resolved) ?: temporary.fileSystemRepresentation;
    char ownPath[PATH_MAX] = {0};
    snprintf(ownPath, sizeof(ownPath), "%s", own);
    size_t ownLength = strlen(ownPath);
    while (ownLength > 1 && ownPath[ownLength - 1] == '/') ownPath[--ownLength] = 0;

    char* ownToken = gIssueFile("com.apple.app-sandbox.read-write", ownPath, 0);
    int64_t ownHandle = ownToken ? gConsume(ownToken) : -1;
    free(ownToken);
    if (ownHandle < 0) {
        BLAPFSLog(event, [NSString stringWithFormat:@"APFS own extension consume failed errno=%d", errno]);
        return NO;
    }
    if (!gHeldHandles) gHeldHandles = [NSMutableArray array];
    [gHeldHandles addObject:@(ownHandle)];

    uint64_t proc = 0, procRo = 0, backref = 0, cred = 0, label = 0, sandbox = 0, set = 0, extension = 0;
    BOOL patched = NO;
    uint64_t originalLength = UINT64_MAX;
    NSMutableDictionary<NSString*, NSString*>* tokens = [NSMutableDictionary dictionary];
    NSString* failure = nil;

    if (!RCDemoResolveProcByPID(getpid(), &proc)) {
        failure = @"APFS self proc lookup failed; nothing was changed";
    } else if (!BLReadPtr(proc + BLProcProcROOffset, &procRo) || !BLReadPtr(procRo, &backref) || backref != proc) {
        failure = @"APFS proc_ro layout check failed; nothing was changed";
    } else if (!BLReadPtr(procRo + BLProcRoUcredOffset, &cred) || !BLReadPtr(cred + BLUcredCrLabelOffset, &label) ||
               !BLReadPtr(label + BLLabelSandboxOffset, &sandbox) || !BLReadPtr(sandbox + BLSandboxExtensionSetOffset, &set)) {
        failure = @"APFS sandbox label walk failed; nothing was changed";
    } else if (!BLFindOwnExtension(set, ownPath, &extension)) {
        failure = @"APFS own extension record not found; nothing was changed";
    } else if (!BLRead(extension + BLExtensionLengthOffset, &originalLength, sizeof(originalLength))) {
        failure = @"APFS extension length read failed; nothing was changed";
    } else {
        // Clear the length with exact stores, re-reading between attempts:
        // ANE stores can publish after the write call returns.
        for (int attempt = 0; attempt < 4 && failure == nil; attempt++) {
            uint64_t length = UINT64_MAX;
            if (!BLRead(extension + BLExtensionLengthOffset, &length, sizeof(length))) {
                failure = @"APFS extension length readback failed";
                break;
            }
            if (length == 0) break;
            if (krw_kwrite64(extension + BLExtensionLengthOffset, 0) != KRWStatusOK) {
                failure = @"APFS extension length zero-store failed";
                break;
            }
            usleep(450 * 1000);
        }
        uint64_t finalLength = UINT64_MAX;
        if (!failure && (!BLRead(extension + BLExtensionLengthOffset, &finalLength, sizeof(finalLength)) || finalLength != 0)) {
            failure = @"APFS extension length did not clear";
        }
        if (!failure) {
            patched = YES;
            for (NSString* root in @[@"/", @"/private/var"]) {
                char* token = gIssueFile("com.apple.app-sandbox.read-write", root.fileSystemRepresentation, 0);
                if (token) {
                    tokens[root] = [NSString stringWithUTF8String:token];
                    free(token);
                } else {
                    BLAPFSLog(event, [NSString stringWithFormat:@"APFS token for %@ refused errno=%d", root, errno]);
                }
            }
        }
    }

    // Releasing our handle unlinks+frees the (possibly patched) record.
    int released = gRelease(ownHandle);
    if (released == 0) {
        [gHeldHandles removeObject:@(ownHandle)];
    } else {
        BOOL restored = patched && originalLength != UINT64_MAX && krw_kwrite64(extension + BLExtensionLengthOffset, originalLength) == KRWStatusOK;
        BLAPFSLog(event, [NSString stringWithFormat:@"APFS own handle release failed ret=%d restored=%d", released, restored]);
        if (!restored) {
            if (!failure) failure = @"APFS own extension could not be released or restored";
        }
    }
    if (failure) {
        BLAPFSLog(event, failure);
        return NO;
    }
    if (!tokens.count) {
        BLAPFSLog(event, @"APFS sandbox refused root file tokens");
        return NO;
    }

    NSMutableArray<NSNumber*>* attemptHandles = [NSMutableArray array];
    BOOL consumed = BLConsumeTokens(tokens, attemptHandles);
    if (!consumed || !BLVerifyRootAccess()) {
        BLReleaseAttemptHandles(attemptHandles);
        BLAPFSLog(event, @"APFS tokens issued but root access verification failed; attempt released");
        return NO;
    }
    NSString* boot = BLBootSessionUUID();
    if (boot) {
        [[NSUserDefaults standardUserDefaults] setObject:@{@"boot" : boot, @"tokens" : tokens} forKey:@"BL27RootFileTokens"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
    gEscaped = YES;
    BLAPFSLog(event, @"APFS sandbox token escape ok — /private/var reachable");
    return YES;
}

// MARK: - fsnode discovery

static BOOL BLFsnodeMatches(uint64_t fsnode, const struct stat* st) {
    if (!fsnode || !st || !RCDemoKernelPointer(fsnode)) return NO;
    uint64_t ino = 0;
    uint32_t uid = 0, gid = 0;
    uint16_t mode = 0;
    return BLRead(fsnode + BLFsnodeInoOffset, &ino, sizeof(ino)) && BLRead(fsnode + BLFsnodeOwnerOffset, &uid, sizeof(uid)) &&
           BLRead(fsnode + BLFsnodeOwnerOffset + 4, &gid, sizeof(gid)) && BLRead(fsnode + BLFsnodeModeOffset, &mode, sizeof(mode)) &&
           ino == (uint64_t)st->st_ino && uid == (uint32_t)st->st_uid && gid == (uint32_t)st->st_gid && mode == (uint16_t)st->st_mode;
}

static uint64_t BLVnodeForDescriptor(uint64_t proc, int fd) {
    uint64_t ofiles = 0, fileproc = 0, glob = 0, vnode = 0;
    if (!BLReadPtr(proc + BLProcPFdOffset + BLFiledescOfilesOffset, &ofiles)) return 0;
    if (!BLReadPtr(ofiles + 8ULL * (uint64_t)fd, &fileproc)) return 0;
    if (!BLReadPtr(fileproc + BLFileprocGlobOffset, &glob)) return 0;
    if (!BLReadPtr(glob + BLFileglobDataOffset, &vnode)) return 0;
    return vnode;
}

static BOOL BLVnodeNameEquals(uint64_t vnode, const char* component, size_t componentLength) {
    uint64_t rawName = 0;
    if (!BLRead(vnode + BLVnodeNameOffset, &rawName, sizeof(rawName)) || !rawName) return NO;
    uint64_t namePtr = RCDemoPointerForAccess(rawName);
    if (!RCDemoKernelPointer(namePtr)) return NO;
    char buffer[256] = {0};
    size_t wanted = componentLength + 1;
    if (wanted > sizeof(buffer)) return NO;
    return BLRead(namePtr, buffer, wanted) && memcmp(buffer, component, componentLength) == 0 && buffer[componentLength] == 0;
}

/* Walk the namecache from an open root directory vnode, component by
 * component. Kernel-side only: works even when DAC blocks lstat/open on
 * intermediate directories (e.g. /var/protected/trustd). The optional
 * expected stat, when lstat succeeded, must match the final fsnode. */
static BOOL BLFsnodeFromRootWalk(NSString* path, uint64_t proc, const struct stat* _Nullable expected, uint64_t* fsnodeOut, int* pinFdOut) {
    int rootFd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (rootFd < 0) return NO;
    uint64_t vnode = BLVnodeForDescriptor(proc, rootFd);
    if (!vnode) {
        close(rootFd);
        return NO;
    }
    NSArray<NSString*>* components = [path componentsSeparatedByString:@"/"];
    for (NSString* component in components) {
        if (!component.length) continue;
        const char* name = component.UTF8String;
        size_t nameLength = strlen(name);
        uint64_t entry = 0, foundVnode = 0;
        if (!BLReadPtrOrNull(vnode + BLVnodeNcChildrenOffset, &entry)) {
            close(rootFd);
            return NO;
        }
        for (unsigned step = 0; entry && step < BLMaxWalkSteps; step++) {
            uint64_t child = 0;
            if (!BLReadPtr(entry + BLNamecacheVpOffset, &child)) break;
            if (RCDemoKernelPointer(child) && BLVnodeNameEquals(child, name, nameLength)) {
                foundVnode = child;
                break;
            }
            uint64_t next = 0;
            if (!BLReadPtrOrNull(entry + BLNamecacheNextOffset, &next) || next == entry) break;
            entry = next;
        }
        if (!foundVnode) {
            close(rootFd);
            return NO;
        }
        vnode = foundVnode;
    }
    uint64_t fsnode = 0;
    if (!BLReadPtr(vnode + BLVnodeDataOffset, &fsnode) || (expected && !BLFsnodeMatches(fsnode, expected))) {
        close(rootFd);
        return NO;
    }
    *fsnodeOut = fsnode;
    *pinFdOut = rootFd;
    return YES;
}

static BOOL BLFsnodeForPath(NSString* path, uint64_t proc, const struct stat* _Nullable st, uint64_t* fsnodeOut, int* pinFdOut) {
    *pinFdOut = -1;
    if (st) {
        int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW);
        if (fd >= 0) {
            struct stat opened = {0};
            uint64_t vnode = BLVnodeForDescriptor(proc, fd);
            uint64_t fsnode = 0;
            if (fstat(fd, &opened) == 0 && opened.st_ino == st->st_ino && opened.st_dev == st->st_dev && vnode &&
                BLReadPtr(vnode + BLVnodeDataOffset, &fsnode) && BLFsnodeMatches(fsnode, st)) {
                *fsnodeOut = fsnode;
                *pinFdOut = fd;
                return YES;
            }
            close(fd);
        }
    }
    return BLFsnodeFromRootWalk(path, proc, st, fsnodeOut, pinFdOut);
}

// MARK: - verified inode writes

static BOOL BLWriteOwner(uint64_t fsnode, uid_t uid, gid_t gid) {
    const uint64_t value = (uint64_t)uid | ((uint64_t)gid << 32);
    if (krw_kwrite64(fsnode + BLFsnodeOwnerOffset, value) != KRWStatusOK) return NO;
    uint64_t check = 0;
    return BLRead(fsnode + BLFsnodeOwnerOffset, &check, sizeof(check)) && check == value;
}

static BOOL BLWriteModeBits(uint64_t fsnode, uint16_t addBits) {
    uint64_t current = 0;
    if (!BLRead(fsnode + BLFsnodeModeOffset, &current, sizeof(current))) return NO;
    uint64_t value = current | (uint64_t)addBits;
    if (value == current) return YES;
    if (krw_kwrite64(fsnode + BLFsnodeModeOffset, value) != KRWStatusOK) return NO;
    uint64_t check = 0;
    return BLRead(fsnode + BLFsnodeModeOffset, &check, sizeof(check)) && check == value;
}

// MARK: - sanitized sqlite tombstone (valid.sqlite3)
//
// Why not a directory or a /dev/null symlink for the sqlite file? Measured
// SQLite unix-VFS semantics: a directory fails open with CANTOPEN/IOERR on
// *reads*; a /dev/null symlink canonicalizes sidecars into /dev and every
// write fails SQLITE_READONLY_DIRECTORY — the same user-visible string as
// SQLITE_READONLY. The strongest static tombstone is a valid empty WAL-mode
// database (real schema, zero rows) at mode 0444 in a daemon-writable
// directory: reads are perfectly clean, revocation rows can never persist
// (the daemon cannot write or chmod a file it does not own), and the only
// residual is a background-log READONLY if the daemon tries to ingest a
// new revocation — never on the launch-check read path.

static BOOL BLCopyRegularFile(const char* src, const char* dst) {
    FILE* in = fopen(src, "rb");
    if (!in) return NO;
    FILE* out = fopen(dst, "wb");
    if (!out) {
        fclose(in);
        return NO;
    }
    char buffer[16384];
    size_t n = 0;
    BOOL ok = YES;
    while ((n = fread(buffer, 1, sizeof(buffer), in)) > 0) {
        if (fwrite(buffer, 1, n, out) != n) {
            ok = NO;
            break;
        }
    }
    if (ferror(in)) ok = NO;
    fclose(in);
    if (fclose(out) != 0) ok = NO;
    return ok;
}

static BOOL BLSqliteIntegrityOK(sqlite3* db) {
    sqlite3_stmt* stmt = nil;
    BOOL ok = NO;
    if (sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &stmt, nil) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char* text = sqlite3_column_text(stmt, 0);
            ok = text && strcmp((const char*)text, "ok") == 0;
        }
    }
    if (stmt) sqlite3_finalize(stmt);
    return ok;
}

static BOOL BLSqliteExecOK(sqlite3* db, const char* sql) {
    char* err = nil;
    BOOL ok = sqlite3_exec(db, sql, nil, nil, &err) == SQLITE_OK;
    if (err) sqlite3_free(err);
    return ok;
}

/* Builds the tombstone DB at a temp path. With srcPath: copies the live DB
 * (and its -wal when present), deletes every row from every table, VACUUMs,
 * checkpoints, and converts the header to WAL — schema preserved exactly.
 * Without srcPath (v1 directory tombstone conversion, original schema is
 * gone): creates an empty WAL-header DB with no tables. */
static BOOL BLMakeSanitizedDB(NSString* _Nullable srcPath, NSString** tmpOut, BLWipeEventBlock _Nullable event) {
    NSString* tmpDir = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"bl27-db-%d", getpid()]];
    [[NSFileManager defaultManager] createDirectoryAtPath:tmpDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString* tmpPath = [tmpDir stringByAppendingPathComponent:@"valid.sqlite3"];
    unlink(tmpPath.fileSystemRepresentation);
    unlink([tmpPath stringByAppendingString:@"-wal"].fileSystemRepresentation);

    if (srcPath) {
        if (!BLCopyRegularFile(srcPath.fileSystemRepresentation, tmpPath.fileSystemRepresentation)) {
            BLAPFSLog(event, @"APFS sanitized-copy source read failed");
            return NO;
        }
        NSString* walSrc = [srcPath stringByAppendingString:@"-wal"];
        struct stat walStat = {0};
        if (lstat(walSrc.fileSystemRepresentation, &walStat) == 0 && S_ISREG(walStat.st_mode)) {
            BLCopyRegularFile(walSrc.fileSystemRepresentation, [tmpPath stringByAppendingString:@"-wal"].fileSystemRepresentation);
        }
    }

    sqlite3* db = nil;
    if (sqlite3_open(tmpPath.fileSystemRepresentation, &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        BLAPFSLog(event, @"APFS sanitized-copy open failed");
        return NO;
    }
    BOOL ok = YES;
    if (srcPath) {
        if (!BLSqliteIntegrityOK(db)) {
            BLAPFSLog(event, @"APFS sanitized-copy integrity check failed; refusing to install");
            ok = NO;
        } else {
            NSMutableArray<NSString*>* tables = [NSMutableArray array];
            sqlite3_stmt* stmt = nil;
            if (sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';", -1, &stmt, nil) == SQLITE_OK) {
                while (sqlite3_step(stmt) == SQLITE_ROW) {
                    const unsigned char* name = sqlite3_column_text(stmt, 0);
                    if (name) [tables addObject:[NSString stringWithUTF8String:(const char*)name]];
                }
            }
            if (stmt) sqlite3_finalize(stmt);
            for (NSString* table in tables) {
                NSString* quoted = [table stringByReplacingOccurrencesOfString:@"\"" withString:@"\"\""];
                NSString* sql = [NSString stringWithFormat:@"DELETE FROM \"%@\";", quoted];
                if (!BLSqliteExecOK(db, sql.UTF8String)) {
                    BLAPFSLog(event, [NSString stringWithFormat:@"APFS row-delete failed for table %@", table]);
                    ok = NO;
                    break;
                }
            }
            if (ok && !BLSqliteExecOK(db, "VACUUM;")) ok = NO;
        }
    } else {
        // Empty WAL-header DB: force one write transaction so the header
        // is materialized, then drop the probe table.
        ok = BLSqliteExecOK(db, "CREATE TABLE bl27_probe(x); DROP TABLE bl27_probe;");
    }
    if (ok) {
        sqlite3_stmt* stmt = nil;
        ok = sqlite3_prepare_v2(db, "PRAGMA journal_mode=WAL;", -1, &stmt, nil) == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW &&
             sqlite3_column_text(stmt, 0) && strcmp((const char*)sqlite3_column_text(stmt, 0), "wal") == 0;
        if (stmt) sqlite3_finalize(stmt);
        if (!ok) BLAPFSLog(event, @"APFS journal_mode=WAL conversion failed");
    }
    if (ok) BLSqliteExecOK(db, "PRAGMA wal_checkpoint(TRUNCATE);");
    sqlite3_close(db);
    unlink([tmpPath stringByAppendingString:@"-wal"].fileSystemRepresentation);
    unlink([tmpPath stringByAppendingString:@"-shm"].fileSystemRepresentation);
    unlink([tmpPath stringByAppendingString:@"-journal"].fileSystemRepresentation);
    if (!ok) return NO;
    *tmpOut = tmpPath;
    return YES;
}

static BOOL BLInstallSanitizedDB(NSString* tmpPath, NSString* destPath) {
    FILE* in = fopen(tmpPath.fileSystemRepresentation, "rb");
    if (!in) return NO;
    FILE* out = fopen(destPath.fileSystemRepresentation, "wb");
    if (!out) {
        fclose(in);
        return NO;
    }
    char buffer[16384];
    size_t n = 0;
    BOOL ok = YES;
    while ((n = fread(buffer, 1, sizeof(buffer), in)) > 0) {
        if (fwrite(buffer, 1, n, out) != n) {
            ok = NO;
            break;
        }
    }
    if (fchmod(fileno(out), 0444) != 0) ok = NO;
    fclose(in);
    if (fclose(out) != 0) ok = NO;
    if (ok) sync();
    return ok;
}

static BOOL BLVerifyInstalledDB(NSString* path) {
    sqlite3* db = nil;
    if (sqlite3_open_v2(path.fileSystemRepresentation, &db, SQLITE_OPEN_READONLY, nil) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return NO;
    }
    BOOL ok = BLSqliteIntegrityOK(db);
    sqlite3_close(db);
    return ok;
}

static BOOL BLRemovePathIfPresent(NSString* path) {
    struct stat st = {0};
    if (lstat(path.fileSystemRepresentation, &st) != 0) return errno == ENOENT;
    int rc = S_ISDIR(st.st_mode) ? rmdir(path.fileSystemRepresentation) : unlink(path.fileSystemRepresentation);
    if (rc != 0) return NO;
    errno = 0;
    return lstat(path.fileSystemRepresentation, &st) != 0 && errno == ENOENT;
}

// MARK: - the wipe itself

BOOL BLAPFSWipePath(NSString* path, BLWipeEventBlock _Nullable event, NSString* _Nullable* _Nullable detailOut) {
    void (^finish)(NSString*) = ^void(NSString* detail) {
        if (detailOut) *detailOut = detail;
        BLAPFSLog(event, [NSString stringWithFormat:@"APFS %@ · %@", path.lastPathComponent, detail]);
    };
    struct stat st = {0};
    BOOL haveStat = lstat(path.fileSystemRepresentation, &st) == 0;
    // v1 directory tombstones on plist targets are already DEAD; on the
    // sqlite main file they are converted below (see sqlite branch).
    BOOL wasDirectory = haveStat && S_ISDIR(st.st_mode);
    NSString* baseName = path.lastPathComponent;
    BOOL isSqliteMain = [baseName isEqualToString:@"valid.sqlite3"];
    BOOL isSqliteSidecar = [baseName hasPrefix:@"valid.sqlite3-"];
    if (wasDirectory && !isSqliteMain && !isSqliteSidecar) {
        finish(@"already a directory tombstone");
        return YES;
    }
    NSString* parent = path.stringByDeletingLastPathComponent;
    struct stat parentStat = {0};
    BOOL haveParentStat = lstat(parent.fileSystemRepresentation, &parentStat) == 0;

    uint64_t proc = 0;
    if (!RCDemoResolveProcByPID(getpid(), &proc)) {
        finish(@"self proc lookup failed");
        return NO;
    }

    uint64_t fileFsnode = 0, parentFsnode = 0;
    int filePin = -1, parentPin = -1, walkPin = -1;
    BOOL dead = NO;
    NSString* detail = nil;
    BOOL changedParent = NO;
    BOOL changedFile = NO;
    NSString* sanitizedTmp = nil; // hoisted: goto done must not cross ARC inits
    uint64_t savedFileOwner = 0, savedFileModeQword = 0;
    BOOL haveSavedFileAttrs = NO;

    if (!BLFsnodeForPath(path, proc, haveStat ? &st : nil, &fileFsnode, &filePin)) {
        detail = @"no verified fsnode for file (lstat/open/namecache all refused)";
        goto done;
    }
    if (!BLFsnodeForPath(parent, proc, haveParentStat ? &parentStat : nil, &parentFsnode, &walkPin)) {
        detail = @"no verified fsnode for parent directory";
        goto done;
    }
    // Snapshot the file's original owner/mode qwords BEFORE touching them.
    // A failure after chown must restore them: leaving a regular file
    // owned by mobile (readable, not writable by its daemon) is exactly
    // what makes trustd surface SQLITE_READONLY ("attempt to write a
    // readonly database") on the next launch check.
    haveSavedFileAttrs = BLRead(fileFsnode + BLFsnodeOwnerOffset, &savedFileOwner, sizeof(savedFileOwner)) &&
                         BLRead(fileFsnode + BLFsnodeModeOffset, &savedFileModeQword, sizeof(savedFileModeQword));
    // Parent first: owner + owner-rwx so unlink/mkdir DAC passes.
    if (!BLWriteOwner(parentFsnode, getuid(), getgid()) || !BLWriteModeBits(parentFsnode, 0700)) {
        detail = @"parent inode write failed";
        goto done;
    }
    changedParent = YES;
    if (!BLWriteOwner(fileFsnode, getuid(), getgid())) {
        detail = @"file inode write failed";
        goto done;
    }
    changedFile = YES;
    if (!BLWriteModeBits(fileFsnode, 0600)) {
        detail = @"file inode write failed";
        goto done;
    }
    // SQLite main file: build the sanitized tombstone BEFORE unlinking the
    // only schema source. v1 directory conversions have no schema left and
    // get an empty WAL-header DB instead. (sanitizedTmp declared at top.)
    if (isSqliteMain && !BLMakeSanitizedDB(wasDirectory ? nil : path, &sanitizedTmp, event)) {
        detail = wasDirectory ? @"empty WAL DB build failed" : @"sanitized copy failed (schema source unreadable) — file restored, RemoteCall fallback may directory-tombstone";
        goto done;
    }
    sync();
    errno = 0;
    int removalResult = wasDirectory ? rmdir(path.fileSystemRepresentation) : unlink(path.fileSystemRepresentation);
    if (removalResult != 0) {
        detail = [NSString stringWithFormat:@"%s failed errno=%d (%s)", wasDirectory ? "rmdir" : "unlink", errno, strerror(errno)];
        goto done;
    }
    if (isSqliteMain) {
        if (!BLInstallSanitizedDB(sanitizedTmp, path)) {
            detail = @"sanitized DB install failed — path left absent, daemon recreates fresh on next open";
            goto done;
        }
        BLRemovePathIfPresent([path stringByAppendingString:@"-wal"]);
        BLRemovePathIfPresent([path stringByAppendingString:@"-shm"]);
        BLRemovePathIfPresent([path stringByAppendingString:@"-journal"]);
        struct stat installed = {0};
        if (lstat(path.fileSystemRepresentation, &installed) != 0 || !S_ISREG(installed.st_mode) || !BLVerifyInstalledDB(path)) {
            detail = @"installed DB failed lstat/integrity verification";
            goto done;
        }
        dead = YES;
        detail = wasDirectory ? @"converted directory tombstone to sanitized WAL DB (0444, reads clean)"
                              : @"sanitized empty WAL DB installed (0444, clean reads, revokes cannot persist)";
    } else if (isSqliteSidecar) {
        struct stat absent = {0};
        errno = 0;
        if (lstat(path.fileSystemRepresentation, &absent) == 0 || errno != ENOENT) {
            detail = @"sidecar removal unverified";
            goto done;
        }
        dead = YES;
        detail = @"sidecar removed (recreates beside sanitized DB in daemon-writable dir)";
    } else {
        errno = 0;
        if (mkdir(path.fileSystemRepresentation, 0755) != 0) {
            detail = [NSString stringWithFormat:@"unlinked but mkdir failed errno=%d (%s) — daemon may recreate until reboot", errno, strerror(errno)];
            goto done;
        }
        sync();
        struct stat madeDir = {0};
        if (lstat(path.fileSystemRepresentation, &madeDir) != 0 || !S_ISDIR(madeDir.st_mode)) {
            detail = @"mkdir reported success but lstat does not see a directory";
            goto done;
        }
        dead = YES;
        detail = @"APFS directory tombstone verified";
    }

done:
    // Transactional restore: never leave a daemon-owned database as a
    // mobile-owned regular file (that state reads back SQLITE_READONLY
    // for the daemon). Only meaningful while the file still exists as a
    // regular file — after a successful unlink there is nothing to restore.
    if (changedFile && !dead && haveSavedFileAttrs) {
        struct stat stillThere = {0};
        if (lstat(path.fileSystemRepresentation, &stillThere) == 0 && S_ISREG(stillThere.st_mode)) {
            BOOL restored = krw_kwrite64(fileFsnode + BLFsnodeOwnerOffset, savedFileOwner) == KRWStatusOK &&
                            krw_kwrite64(fileFsnode + BLFsnodeModeOffset, savedFileModeQword) == KRWStatusOK;
            if (!restored) BLAPFSLog(event, [NSString stringWithFormat:@"APFS file restore incomplete for %@ — ownership may be left changed", path.lastPathComponent]);
        }
    }
    if (changedParent && haveParentStat) {
        BOOL restored = BLWriteOwner(parentFsnode, parentStat.st_uid, parentStat.st_gid);
        uint64_t current = 0;
        if (restored && BLRead(parentFsnode + BLFsnodeModeOffset, &current, sizeof(current))) {
            uint64_t value = (current & ~0xFFFFULL) | (uint64_t)(parentStat.st_mode & 0xFFFF);
            restored = krw_kwrite64(parentFsnode + BLFsnodeModeOffset, value) == KRWStatusOK;
        }
        struct stat afterParent = {0};
        if (restored && lstat(parent.fileSystemRepresentation, &afterParent) == 0) {
            restored = afterParent.st_uid == parentStat.st_uid && afterParent.st_gid == parentStat.st_gid &&
                       (afterParent.st_mode & 0xFFFF) == (parentStat.st_mode & 0xFFFF);
        }
        if (!restored) BLAPFSLog(event, [NSString stringWithFormat:@"APFS parent restore incomplete for %@ — check ownership manually", parent]);
    }
    if (filePin >= 0) close(filePin);
    if (parentPin >= 0) close(parentPin);
    if (walkPin >= 0) close(walkPin);
    finish(detail ?: @"unknown failure");
    return dead;
}
