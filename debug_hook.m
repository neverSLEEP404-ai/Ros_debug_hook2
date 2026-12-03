#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#import <CoreFoundation/CoreFoundation.h>
#import <libkern/OSCacheControl.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <os/lock.h>
#import <sys/socket.h>
#import <arpa/inet.h>
#import <stdatomic.h>
#import <stdint.h>
#import <string.h>
#import "fishhook.h"

// កំណត់ 0 ដើម្បីបិទ Hook ធ្ងន់ៗ (DIAG_006, DIAG_007, Python trace) សម្រាប់តេស្ត Scene Lifecycle
// កំណត់ 1 ដើម្បីបើកការ Trace ទាំងអស់ឡើងវិញ
#define ENABLE_HEAVY_TRACE 0

#if ENABLE_HEAVY_TRACE
static const char *const kDiagBuild = "DIAG_007_PLAYER_LOOKUP_TRACE";
#else
static const char *const kDiagBuild = "DIAG_008_RSA_ONLY_CONTROLLED_TEST";
#endif

static const uint8_t kExpectedClientUUID[16] = {
    0x43, 0x17, 0x78, 0x11, 0x76, 0x7c, 0x31, 0x59,
    0x82, 0x00, 0xee, 0xc0, 0x13, 0xa1, 0x13, 0x98
};

static const char *const kEmulatorPublicKeyPEM =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDL+CkxaJcxOPVby8ik34WJT7P1\n"
    "+nYZvTIddJQiK+TXVwQIA+6BNroaQ13p+334+jeKAHOUUngK0OLBto3UUzmCDLhZ\n"
    "Egw9zb8bunLZQ4/4W9sW9BcMiFYtg5bqV+xJXTPFzOiES2nVzlrddE4uEJtCgPs4\n"
    "gW6bz2Rxz/49lETOewIDAQAB\n"
    "-----END PUBLIC KEY-----";

static const uintptr_t kLoginHandlerOnLoginReplyRVA = 0x008a83f8;
static const uintptr_t kPublicKeyCipherSetKeyRVA = 0x00927a20;

static const uint8_t kLoginReplyPrologue[] = {
    0xff, 0x83, 0x03, 0xd1, 0xfa, 0x67, 0x09, 0xa9,
    0xf8, 0x5f, 0x0a, 0xa9, 0xf6, 0x57, 0x0b, 0xa9
};
static const uint8_t kPublicKeySetKeyPrologue[] = {
    0xff, 0x03, 0x01, 0xd1, 0xf6, 0x57, 0x01, 0xa9,
    0xf4, 0x4f, 0x02, 0xa9, 0xfd, 0x7b, 0x03, 0xa9
};

#if ENABLE_HEAVY_TRACE
static const uintptr_t kPythonDataTypeCreateFromStreamRVA = 0x008fa210;
static const uintptr_t kDataDescriptionCreateFromStreamThunkRVA = 0x008dcbc4;
static const uintptr_t kResolvePlayerHelperRVA = 0x00889548;
static const uintptr_t kSetPlayerRVA = 0x0089a698;

static const uint8_t kPythonDataTypeCreateFromStreamPrologue[] = {
    0xff, 0x43, 0x01, 0xd1, 0xf6, 0x57, 0x02, 0xa9,
    0xf4, 0x4f, 0x03, 0xa9, 0xfd, 0x7b, 0x04, 0xa9
};
static const uint8_t kDataDescriptionCreateFromStreamThunkPrologue[] = {
    0x00, 0x0c, 0x40, 0xf9, 0x09, 0x00, 0x40, 0xf9,
    0x23, 0x2d, 0x40, 0xf9, 0x60, 0x00, 0x1f, 0xd6
};
static const uint8_t kResolvePlayerHelperPrologue[] = {
    0xff, 0x83, 0x01, 0xd1, 0xf4, 0x4f, 0x04, 0xa9,
    0xfd, 0x7b, 0x05, 0xa9, 0xfd, 0x43, 0x01, 0x91
};
#endif

enum { kArm64PatchSize = 16 };

static os_unfair_lock gFileLock = OS_UNFAIR_LOCK_INIT;
static os_unfair_lock gRxLock = OS_UNFAIR_LOCK_INIT;
static NSString *gDiagPath;
static struct {
    size_t datagramLength;
    size_t mercuryPayloadLength;
    uint32_t replyID;
    uint8_t status;
    CFAbsoluteTime receivedAt;
    BOOL valid;
} gLastLoginReply;

static ssize_t (*gOriginalRecvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static void (*gOriginalOnLoginReply)(void *, void *);
static BOOL (*gOriginalPublicKeySetKey)(void *, const void *);

static void diagWrite(NSString *message);
static NSString *hexBytes(const uint8_t *bytes, size_t length);
static const struct mach_header_64 *findMainExecutableHeader(void);

#if ENABLE_HEAVY_TRACE
static os_unfair_lock gPythonTraceLock = OS_UNFAIR_LOCK_INIT;
void *gOriginalPythonDataTypeCreateFromStream;
void *gOriginalDataDescriptionCreateFromStreamThunk;
void *gOriginalResolvePlayerHelper;
void *gOriginalSetPlayer;

typedef struct {
    uint64_t sequence;
    uintptr_t stream;
    uintptr_t cursor;
    uintptr_t end;
    uintptr_t outSlot;
    uint8_t nextBytes[32];
    size_t nextLength;
    uint8_t error;
    BOOL valid;
} PythonTraceEntry;

typedef struct {
    uintptr_t stream;
    uintptr_t firstPythonCursor;
} PythonStreamOrigin;

static PythonTraceEntry gPythonTraceEntries[128];
static PythonStreamOrigin gPythonStreamOrigins[32];
static _Atomic uint64_t gPythonCallSequence = 0;

typedef struct {
    uintptr_t descriptor;
    uintptr_t stream;
    uintptr_t cursor;
    uintptr_t end;
    uintptr_t caller;
    uintptr_t typeVtable;
    uintptr_t createFromStream;
    uint64_t propertyIndex;
    uint64_t sequence;
    BOOL indexKnown;
    char propertyName[96];
    char typeName[128];
    uint8_t firstBytes[8];
    size_t firstLength;
    BOOL valid;
} DataDescriptionTraceEntry;

typedef struct {
    uintptr_t stream;
    uintptr_t firstCursor;
} DataDescriptionStreamOrigin;

static DataDescriptionTraceEntry gDataDescriptionTrace[256];
static DataDescriptionStreamOrigin gDataDescriptionOrigins[32];
static _Atomic uint64_t gDataDescriptionSequence = 0;
static _Atomic uint64_t gResolvePlayerSequence = 0;
static _Atomic uint64_t gSetPlayerSequence = 0;

uint64_t diagDataDescriptionDispatchBefore(uintptr_t descriptor, uintptr_t stream,
                                           uintptr_t outSlot, uintptr_t caller,
                                           uintptr_t x22, uintptr_t x23,
                                           uintptr_t x25);
void diagDataDescriptionDispatchAfter(uintptr_t descriptor, uintptr_t stream,
                                      uintptr_t caller, uintptr_t return0,
                                      uintptr_t return1, uint64_t sequence);
void diagResolvePlayerHelperBefore(uintptr_t self, uintptr_t arg1,
                                   uintptr_t x8Out, uintptr_t caller);
void diagResolvePlayerHelperAfter(uintptr_t self, uintptr_t ret0,
                                  uintptr_t ret1, uintptr_t caller);
void diagSetPlayerBefore(uintptr_t self, uintptr_t candidate,
                         uintptr_t arg2, uintptr_t caller);
void diagSetPlayerAfter(uintptr_t self, uintptr_t candidate,
                        uintptr_t ret0, uintptr_t caller);

static BOOL safeReadMemory(uintptr_t address, void *destination, size_t length) {
    if (!address || !destination || !length) return NO;
    vm_size_t copied = 0;
    kern_return_t result = vm_read_overwrite(
        mach_task_self(), (vm_address_t)address, (vm_size_t)length,
        (vm_address_t)(uintptr_t)destination, &copied);
    return result == KERN_SUCCESS && copied == length;
}

static uintptr_t readVtableRVA(uintptr_t object, uintptr_t base) {
    if (!object || !base) return 0;
    uintptr_t vtable = 0;
    if (!safeReadMemory(object, &vtable, sizeof(vtable)) || vtable < base) return 0;
    return vtable - base;
}

void diagResolvePlayerHelperBefore(uintptr_t self, uintptr_t arg1,
                                   uintptr_t x8Out, uintptr_t caller) {
    uint64_t seq = atomic_fetch_add_explicit(&gResolvePlayerSequence, 1, memory_order_relaxed) + 1;
    const struct mach_header_64 *header = findMainExecutableHeader();
    uintptr_t base = (uintptr_t)header;
    uintptr_t callerRVA = base && caller >= base ? caller - base : 0;
    uintptr_t vtableRVA = readVtableRVA(self, base);
    uintptr_t container200 = 0;
    uintptr_t cache228 = 0;
    BOOL ok200 = self && safeReadMemory(self + 0x200, &container200, sizeof(container200));
    BOOL ok228 = self && safeReadMemory(self + 0x228, &cache228, sizeof(cache228));
    uintptr_t containerVtable = ok200 ? readVtableRVA(container200, base) : 0;
    diagWrite([NSString stringWithFormat:
        @"DIAG_007 resolvePlayer #%llu before caller_rva=0x%lx this=0x%lx this_vtable_rva=0x%lx container_200=0x%lx(ok=%d,vtable=0x%lx) cache_228=0x%lx(ok=%d) arg1=0x%lx x8=0x%lx",
        (unsigned long long)seq, (unsigned long)callerRVA,
        (unsigned long)self, (unsigned long)vtableRVA,
        (unsigned long)container200, ok200 ? 1 : 0, (unsigned long)containerVtable,
        (unsigned long)cache228, ok228 ? 1 : 0,
        (unsigned long)arg1, (unsigned long)x8Out]);
}

void diagResolvePlayerHelperAfter(uintptr_t self, uintptr_t ret0,
                                  uintptr_t ret1, uintptr_t caller) {
    const struct mach_header_64 *header = findMainExecutableHeader();
    uintptr_t base = (uintptr_t)header;
    uintptr_t callerRVA = base && caller >= base ? caller - base : 0;
    uintptr_t cache228After = 0;
    BOOL ok228 = self && safeReadMemory(self + 0x228, &cache228After, sizeof(cache228After));
    uintptr_t retVtable = readVtableRVA(ret0, base);
    diagWrite([NSString stringWithFormat:
        @"DIAG_007 resolvePlayer after caller_rva=0x%lx this=0x%lx return_x0=0x%lx(vtable=0x%lx) return_x1=0x%lx cache_228_after=0x%lx(ok=%d)",
        (unsigned long)callerRVA, (unsigned long)self,
        (unsigned long)ret0, (unsigned long)retVtable,
        (unsigned long)ret1, (unsigned long)cache228After, ok228 ? 1 : 0]);
}

void diagSetPlayerBefore(uintptr_t self, uintptr_t candidate,
                         uintptr_t arg2, uintptr_t caller) {
    uint64_t seq = atomic_fetch_add_explicit(&gSetPlayerSequence, 1, memory_order_relaxed) + 1;
    const struct mach_header_64 *header = findMainExecutableHeader();
    uintptr_t base = (uintptr_t)header;
    uintptr_t callerRVA = base && caller >= base ? caller - base : 0;
    uintptr_t selfVtable = readVtableRVA(self, base);
    uintptr_t candVtable = readVtableRVA(candidate, base);
    uintptr_t helperObj10 = 0;
    BOOL ok10 = candidate && safeReadMemory(candidate + 0x10, &helperObj10, sizeof(helperObj10));
    uintptr_t helperVtable = ok10 ? readVtableRVA(helperObj10, base) : 0;
    uintptr_t container200 = 0;
    uintptr_t cache228 = 0;
    if (ok10 && helperObj10) {
        safeReadMemory(helperObj10 + 0x200, &container200, sizeof(container200));
        safeReadMemory(helperObj10 + 0x228, &cache228, sizeof(cache228));
    }
    diagWrite([NSString stringWithFormat:
        @"DIAG_007 Player::setPlayer #%llu before caller_rva=0x%lx this=0x%lx(vtable=0x%lx) candidate_x1=0x%lx(vtable=0x%lx) entity_plus_10=0x%lx(ok=%d,vtable=0x%lx) container_200=0x%lx cache_228=0x%lx arg2=0x%lx",
        (unsigned long long)seq, (unsigned long)callerRVA,
        (unsigned long)self, (unsigned long)selfVtable,
        (unsigned long)candidate, (unsigned long)candVtable,
        (unsigned long)helperObj10, ok10 ? 1 : 0, (unsigned long)helperVtable,
        (unsigned long)container200, (unsigned long)cache228,
        (unsigned long)arg2]);
}

void diagSetPlayerAfter(uintptr_t self, uintptr_t candidate,
                        uintptr_t ret0, uintptr_t caller) {
    const struct mach_header_64 *header = findMainExecutableHeader();
    uintptr_t base = (uintptr_t)header;
    uintptr_t callerRVA = base && caller >= base ? caller - base : 0;
    uintptr_t helperObj10 = 0;
    uintptr_t cache228After = 0;
    if (candidate && safeReadMemory(candidate + 0x10, &helperObj10, sizeof(helperObj10)) && helperObj10) {
        safeReadMemory(helperObj10 + 0x228, &cache228After, sizeof(cache228After));
    }
    diagWrite([NSString stringWithFormat:
        @"DIAG_007 Player::setPlayer after caller_rva=0x%lx this=0x%lx candidate_x1=0x%lx return_x0=0x%lx entity_plus_10=0x%lx cache_228_after=0x%lx",
        (unsigned long)callerRVA, (unsigned long)self,
        (unsigned long)candidate, (unsigned long)ret0,
        (unsigned long)helperObj10, (unsigned long)cache228After]);
}

__attribute__((used, noinline, naked)) static void diagResolvePlayerHelperThunk(void) {
    __asm__ volatile(
        "sub sp, sp, #0x90\n"
        "stp x0, x1, [sp, #0x00]\n"
        "stp x2, x3, [sp, #0x10]\n"
        "stp x4, x5, [sp, #0x20]\n"
        "stp x6, x7, [sp, #0x30]\n"
        "str x8, [sp, #0x40]\n"
        "stp x29, x30, [sp, #0x50]\n"
        "add x29, sp, #0x50\n"
        "ldr x0, [sp, #0x00]\n"
        "ldr x1, [sp, #0x08]\n"
        "ldr x2, [sp, #0x40]\n"
        "ldr x3, [sp, #0x58]\n"
        "bl _diagResolvePlayerHelperBefore\n"
        "ldp x0, x1, [sp, #0x00]\n"
        "ldp x2, x3, [sp, #0x10]\n"
        "ldp x4, x5, [sp, #0x20]\n"
        "ldp x6, x7, [sp, #0x30]\n"
        "ldr x8, [sp, #0x40]\n"
        "adrp x16, _gOriginalResolvePlayerHelper@PAGE\n"
        "ldr x16, [x16, _gOriginalResolvePlayerHelper@PAGEOFF]\n"
        "blr x16\n"
        "stp x0, x1, [sp, #0x60]\n"
        "ldr x0, [sp, #0x00]\n"
        "ldr x1, [sp, #0x60]\n"
        "ldr x2, [sp, #0x68]\n"
        "ldr x3, [sp, #0x58]\n"
        "bl _diagResolvePlayerHelperAfter\n"
        "ldp x0, x1, [sp, #0x60]\n"
        "ldp x29, x30, [sp, #0x50]\n"
        "add sp, sp, #0x90\n"
        "ret\n");
}

__attribute__((used, noinline, naked)) static void diagSetPlayerThunk(void) {
    __asm__ volatile(
        "sub sp, sp, #0x90\n"
        "stp x0, x1, [sp, #0x00]\n"
        "stp x2, x3, [sp, #0x10]\n"
        "stp x4, x5, [sp, #0x20]\n"
        "stp x6, x7, [sp, #0x30]\n"
        "str x8, [sp, #0x40]\n"
        "stp x29, x30, [sp, #0x50]\n"
        "add x29, sp, #0x50\n"
        "ldr x0, [sp, #0x00]\n"
        "ldr x1, [sp, #0x08]\n"
        "ldr x2, [sp, #0x10]\n"
        "ldr x3, [sp, #0x58]\n"
        "bl _diagSetPlayerBefore\n"
        "ldp x0, x1, [sp, #0x00]\n"
        "ldp x2, x3, [sp, #0x10]\n"
        "ldp x4, x5, [sp, #0x20]\n"
        "ldp x6, x7, [sp, #0x30]\n"
        "ldr x8, [sp, #0x40]\n"
        "adrp x16, _gOriginalSetPlayer@PAGE\n"
        "ldr x16, [x16, _gOriginalSetPlayer@PAGEOFF]\n"
        "blr x16\n"
        "stp x0, x1, [sp, #0x60]\n"
        "ldr x0, [sp, #0x00]\n"
        "ldr x1, [sp, #0x08]\n"
        "ldr x2, [sp, #0x60]\n"
        "ldr x3, [sp, #0x58]\n"
        "bl _diagSetPlayerAfter\n"
        "ldp x0, x1, [sp, #0x60]\n"
        "ldp x29, x30, [sp, #0x50]\n"
        "add sp, sp, #0x90\n"
        "ret\n");
}

static BOOL readPythonStreamState(uintptr_t stream, uintptr_t *cursor,
                                  uintptr_t *end, uint8_t *error) {
    if (!stream) return NO;
    uintptr_t current = 0, limit = 0;
    uint8_t streamError = 0;
    if (!safeReadMemory(stream + 0x10, &current, sizeof(current)) ||
        !safeReadMemory(stream + 0x18, &limit, sizeof(limit)) ||
        !safeReadMemory(stream + 0x08, &streamError, sizeof(streamError)) ||
        !current || limit < current || limit - current > (1ULL << 30)) return NO;
    if (cursor) *cursor = current;
    if (end) *end = limit;
    if (error) *error = streamError;
    return YES;
}

static void readDataDescriptionString(uintptr_t descriptor, char *destination,
                                      size_t destinationSize) {
    if (!destination || destinationSize == 0) return;
    destination[0] = '\0';
    if (!descriptor) return;

    int8_t marker = 0;
    if (!safeReadMemory(descriptor + 0x17, &marker, sizeof(marker))) return;
    uintptr_t source = descriptor;
    size_t length = 0;
    if (marker < 0) {
        uint64_t longLength = 0;
        if (!safeReadMemory(descriptor + 0x08, &longLength, sizeof(longLength)) ||
            !safeReadMemory(descriptor + 0x10, &source, sizeof(source)) ||
            longLength > 4096) return;
        length = (size_t)longLength;
    } else {
        length = (uint8_t)marker;
        if (length > 23) return;
    }
    if (length >= destinationSize) length = destinationSize - 1;
    if (length && !safeReadMemory(source, destination, length)) return;
    destination[length] = '\0';
}

static void readDataTypeName(uintptr_t vtable, char *destination,
                             size_t destinationSize) {
    if (!destination || destinationSize == 0) return;
    destination[0] = '\0';
    uintptr_t typeInfo = 0, nameAddress = 0;
    if (vtable < sizeof(uintptr_t) ||
        !safeReadMemory(vtable - sizeof(uintptr_t), &typeInfo, sizeof(typeInfo)) ||
        !typeInfo ||
        !safeReadMemory(typeInfo + 8, &nameAddress, sizeof(nameAddress)) ||
        !nameAddress) return;
    size_t length = 0;
    for (; length < destinationSize - 1; ++length) {
        if (!safeReadMemory(nameAddress + length, &destination[length], 1)) break;
        if (destination[length] == '\0') return;
    }
    destination[length] = '\0';
}

static uint64_t dataDescriptionRelativeOffset(uintptr_t stream, uintptr_t cursor) {
    uint64_t relative = 0;
    os_unfair_lock_lock(&gPythonTraceLock);
    size_t freeSlot = sizeof(gDataDescriptionOrigins) / sizeof(gDataDescriptionOrigins[0]);
    for (size_t i = 0; i < sizeof(gDataDescriptionOrigins) / sizeof(gDataDescriptionOrigins[0]); ++i) {
        if (gDataDescriptionOrigins[i].stream == stream) {
            relative = cursor >= gDataDescriptionOrigins[i].firstCursor
                ? cursor - gDataDescriptionOrigins[i].firstCursor : 0;
            os_unfair_lock_unlock(&gPythonTraceLock);
            return relative;
        }
        if (!gDataDescriptionOrigins[i].stream &&
            freeSlot == sizeof(gDataDescriptionOrigins) / sizeof(gDataDescriptionOrigins[0])) freeSlot = i;
    }
    if (freeSlot < sizeof(gDataDescriptionOrigins) / sizeof(gDataDescriptionOrigins[0])) {
        gDataDescriptionOrigins[freeSlot].stream = stream;
        gDataDescriptionOrigins[freeSlot].firstCursor = cursor;
    }
    os_unfair_lock_unlock(&gPythonTraceLock);
    return 0;
}

uint64_t diagDataDescriptionDispatchBefore(uintptr_t descriptor, uintptr_t stream,
                                           uintptr_t outSlot, uintptr_t caller,
                                           uintptr_t x22, uintptr_t x23,
                                           uintptr_t x25) {
    DataDescriptionTraceEntry entry = {0};
    entry.sequence = atomic_fetch_add_explicit(&gDataDescriptionSequence, 1,
                                               memory_order_relaxed) + 1;
    entry.descriptor = descriptor;
    entry.stream = stream;
    entry.caller = caller;
    entry.indexKnown = YES;

    const struct mach_header_64 *header = findMainExecutableHeader();
    uintptr_t base = (uintptr_t)header;
    uintptr_t callerRVA = base && caller >= base ? caller - base : 0;
    switch (callerRVA) {
        case 0x0088919c: entry.propertyIndex = x22; break;
        case 0x00889308:
        case 0x008893d4: entry.propertyIndex = x23; break;
        case 0x00881e00:
        case 0x00881ed0: entry.propertyIndex = x25; break;
        default: entry.indexKnown = NO; entry.propertyIndex = UINT64_MAX; break;
    }

    uintptr_t dataType = 0;
    if (descriptor) safeReadMemory(descriptor + 0x18, &dataType, sizeof(dataType));
    if (dataType) {
        safeReadMemory(dataType, &entry.typeVtable, sizeof(entry.typeVtable));
        uintptr_t method = 0;
        if (entry.typeVtable) {
            safeReadMemory(entry.typeVtable + 0x58, &method, sizeof(method));
            if (base && method >= base) entry.createFromStream = method - base;
            readDataTypeName(entry.typeVtable, entry.typeName, sizeof(entry.typeName));
        }
    }
    readDataDescriptionString(descriptor, entry.propertyName, sizeof(entry.propertyName));
    entry.valid = readPythonStreamState(stream, &entry.cursor, &entry.end, NULL);
    if (entry.valid) {
        entry.firstLength = (size_t)((entry.end - entry.cursor) < sizeof(entry.firstBytes)
            ? entry.end - entry.cursor : sizeof(entry.firstBytes));
        if (entry.firstLength && !safeReadMemory(entry.cursor, entry.firstBytes, entry.firstLength)) {
            entry.firstLength = 0;
        }
    }

    os_unfair_lock_lock(&gPythonTraceLock);
    gDataDescriptionTrace[entry.sequence %
        (sizeof(gDataDescriptionTrace) / sizeof(gDataDescriptionTrace[0]))] = entry;
    os_unfair_lock_unlock(&gPythonTraceLock);

    uintptr_t vtableRVA = base && entry.typeVtable >= base ? entry.typeVtable - base : 0;
    NSString *indexText = entry.indexKnown
        ? [NSString stringWithFormat:@"%llu", (unsigned long long)entry.propertyIndex]
        : @"unknown";
    diagWrite([NSString stringWithFormat:
        @"DIAG_006 DataDescription read #%llu caller_rva=0x%lx prop_index=%@ prop_name=%s datatype=%s datatype_vtable_rva=0x%lx createFromStream_rva=0x%lx stream=0x%lx stream_offset=%llu cursor=0x%lx bytes=%@",
        (unsigned long long)entry.sequence, (unsigned long)callerRVA, indexText,
        entry.propertyName[0] ? entry.propertyName : "<unreadable>",
        entry.typeName[0] ? entry.typeName : "<rtti-unreadable>",
        (unsigned long)vtableRVA, (unsigned long)entry.createFromStream,
        (unsigned long)stream,
        (unsigned long long)(entry.valid ? dataDescriptionRelativeOffset(stream, entry.cursor) : 0),
        (unsigned long)entry.cursor, hexBytes(entry.firstBytes, entry.firstLength)]);
    (void)outSlot;
    return entry.sequence;
}

void diagDataDescriptionDispatchAfter(uintptr_t descriptor, uintptr_t stream,
                                      uintptr_t caller, uintptr_t return0,
                                      uintptr_t return1, uint64_t sequence) {
    DataDescriptionTraceEntry entry = {0};
    os_unfair_lock_lock(&gPythonTraceLock);
    entry = gDataDescriptionTrace[sequence %
        (sizeof(gDataDescriptionTrace) / sizeof(gDataDescriptionTrace[0]))];
    os_unfair_lock_unlock(&gPythonTraceLock);
    if (!entry.valid || entry.sequence != sequence || entry.descriptor != descriptor ||
        entry.stream != stream || entry.caller != caller) return;

    uintptr_t cursorAfter = 0, endAfter = 0;
    BOOL validAfter = readPythonStreamState(stream, &cursorAfter, &endAfter, NULL);
    uint64_t consumed = validAfter && cursorAfter >= entry.cursor
        ? cursorAfter - entry.cursor : 0;
    const struct mach_header_64 *header = findMainExecutableHeader();
    uintptr_t base = (uintptr_t)header;
    uintptr_t callerRVA = base && caller >= base ? caller - base : 0;
    uintptr_t vtableRVA = base && entry.typeVtable >= base ? entry.typeVtable - base : 0;
    NSString *indexText = entry.indexKnown
        ? [NSString stringWithFormat:@"%llu", (unsigned long long)entry.propertyIndex]
        : @"unknown";
    diagWrite([NSString stringWithFormat:
        @"DIAG_006 DataDescription done #%llu caller_rva=0x%lx prop_index=%@ prop_name=%s datatype_vtable_rva=0x%lx stream=0x%lx consumed=%llu stream_offset_after=%llu return_x0=0x%lx return_x1=0x%lx",
        (unsigned long long)sequence, (unsigned long)callerRVA, indexText,
        entry.propertyName[0] ? entry.propertyName : "<unreadable>",
        (unsigned long)vtableRVA, (unsigned long)stream, (unsigned long long)consumed,
        (unsigned long long)(validAfter ? dataDescriptionRelativeOffset(stream, cursorAfter) : 0),
        (unsigned long)return0, (unsigned long)return1]);
}

__attribute__((used, noinline, naked)) static void diagDataDescriptionCreateFromStreamThunk(void) {
    __asm__ volatile(
        "sub sp, sp, #0x100\n"
        "stp x0, x1, [sp, #0x00]\n"
        "stp x2, x3, [sp, #0x10]\n"
        "stp x4, x5, [sp, #0x20]\n"
        "stp x6, x7, [sp, #0x30]\n"
        "str x8, [sp, #0x40]\n"
        "stp x19, x20, [sp, #0x48]\n"
        "stp x21, x22, [sp, #0x58]\n"
        "stp x23, x24, [sp, #0x68]\n"
        "stp x25, x26, [sp, #0x78]\n"
        "stp x27, x28, [sp, #0x88]\n"
        "stp x29, x30, [sp, #0x98]\n"
        "stp d8, d9, [sp, #0xc0]\n"
        "stp d10, d11, [sp, #0xd0]\n"
        "stp d12, d13, [sp, #0xe0]\n"
        "stp d14, d15, [sp, #0xf0]\n"
        "ldr x0, [sp, #0x00]\n"
        "ldr x1, [sp, #0x08]\n"
        "ldr x2, [sp, #0x40]\n"
        "ldr x3, [sp, #0xa0]\n"
        "ldr x4, [sp, #0x60]\n"
        "ldr x5, [sp, #0x68]\n"
        "ldr x6, [sp, #0x78]\n"
        "bl _diagDataDescriptionDispatchBefore\n"
        "str x0, [sp, #0xa8]\n"
        "ldp x0, x1, [sp, #0x00]\n"
        "ldp x2, x3, [sp, #0x10]\n"
        "ldp x4, x5, [sp, #0x20]\n"
        "ldp x6, x7, [sp, #0x30]\n"
        "ldr x8, [sp, #0x40]\n"
        "adrp x16, _gOriginalDataDescriptionCreateFromStreamThunk@PAGE\n"
        "ldr x16, [x16, _gOriginalDataDescriptionCreateFromStreamThunk@PAGEOFF]\n"
        "blr x16\n"
        "stp x0, x1, [sp, #0xb0]\n"
        "ldr x0, [sp, #0x00]\n"
        "ldr x1, [sp, #0x08]\n"
        "ldr x2, [sp, #0xa0]\n"
        "ldr x3, [sp, #0xb0]\n"
        "ldr x4, [sp, #0xb8]\n"
        "ldr x5, [sp, #0xa8]\n"
        "bl _diagDataDescriptionDispatchAfter\n"
        "ldp x0, x1, [sp, #0xb0]\n"
        "ldp x19, x20, [sp, #0x48]\n"
        "ldp x21, x22, [sp, #0x58]\n"
        "ldp x23, x24, [sp, #0x68]\n"
        "ldp x25, x26, [sp, #0x78]\n"
        "ldp x27, x28, [sp, #0x88]\n"
        "ldp x29, x30, [sp, #0x98]\n"
        "ldp d8, d9, [sp, #0xc0]\n"
        "ldp d10, d11, [sp, #0xd0]\n"
        "ldp d12, d13, [sp, #0xe0]\n"
        "ldp d14, d15, [sp, #0xf0]\n"
        "add sp, sp, #0x100\n"
        "ret\n");
}

static uintptr_t pythonStreamRelativeOffset(uintptr_t stream, uintptr_t cursor) {
    uintptr_t offset = 0;
    os_unfair_lock_lock(&gPythonTraceLock);
    size_t freeSlot = sizeof(gPythonStreamOrigins) / sizeof(gPythonStreamOrigins[0]);
    for (size_t i = 0; i < sizeof(gPythonStreamOrigins) / sizeof(gPythonStreamOrigins[0]); ++i) {
        if (gPythonStreamOrigins[i].stream == stream) {
            offset = cursor >= gPythonStreamOrigins[i].firstPythonCursor
                ? cursor - gPythonStreamOrigins[i].firstPythonCursor : 0;
            os_unfair_lock_unlock(&gPythonTraceLock);
            return offset;
        }
        if (!gPythonStreamOrigins[i].stream && freeSlot == sizeof(gPythonStreamOrigins) / sizeof(gPythonStreamOrigins[0])) freeSlot = i;
    }
    if (freeSlot < sizeof(gPythonStreamOrigins) / sizeof(gPythonStreamOrigins[0])) {
        gPythonStreamOrigins[freeSlot].stream = stream;
        gPythonStreamOrigins[freeSlot].firstPythonCursor = cursor;
    }
    os_unfair_lock_unlock(&gPythonTraceLock);
    return 0;
}

__attribute__((used, noinline))
static uint64_t diagPythonBefore(uintptr_t self, uintptr_t stream, uintptr_t outSlot) {
    (void)self;
    uint64_t sequence = atomic_fetch_add_explicit(&gPythonCallSequence, 1, memory_order_relaxed) + 1;
    PythonTraceEntry entry = {0};
    entry.sequence = sequence;
    entry.stream = stream;
    entry.outSlot = outSlot;
    entry.valid = readPythonStreamState(stream, &entry.cursor, &entry.end, &entry.error);
    if (entry.valid) {
        entry.nextLength = (size_t)((entry.end - entry.cursor) < sizeof(entry.nextBytes)
            ? entry.end - entry.cursor : sizeof(entry.nextBytes));
        if (entry.nextLength && !safeReadMemory(entry.cursor, entry.nextBytes, entry.nextLength)) {
            entry.nextLength = 0;
        }
    }
    uintptr_t relative = entry.valid ? pythonStreamRelativeOffset(stream, entry.cursor) : 0;
    os_unfair_lock_lock(&gPythonTraceLock);
    gPythonTraceEntries[sequence % (sizeof(gPythonTraceEntries) / sizeof(gPythonTraceEntries[0]))] = entry;
    os_unfair_lock_unlock(&gPythonTraceLock);
    diagWrite([NSString stringWithFormat:
        @"PythonDataType::createFromStream #%llu before self=0x%lx stream=0x%lx outSlot=0x%lx cursor=0x%lx remaining=%llu relative_to_first_python=%llu error=%u next32=%@",
        (unsigned long long)sequence, (unsigned long)self, (unsigned long)stream,
        (unsigned long)outSlot, (unsigned long)entry.cursor,
        (unsigned long long)(entry.valid ? entry.end - entry.cursor : 0),
        (unsigned long long)relative, entry.error,
        hexBytes(entry.nextBytes, entry.nextLength)]);
    return sequence;
}

static NSString *pythonObjectTypeName(uintptr_t object) {
    uintptr_t typeObject = 0;
    if (!object || !safeReadMemory(object + sizeof(uintptr_t), &typeObject, sizeof(typeObject)) || !typeObject) {
        return @"null-or-unreadable";
    }
    uintptr_t nameAddress = 0;
    if (!safeReadMemory(typeObject + 24, &nameAddress, sizeof(nameAddress)) || !nameAddress) {
        return @"non-null-type-name-unreadable";
    }
    char name[96] = {0};
    size_t length = 0;
    for (; length < sizeof(name) - 1; ++length) {
        if (!safeReadMemory(nameAddress + length, &name[length], 1)) return @"non-null-type-name-unreadable";
        if (name[length] == '\0') break;
    }
    return length ? [NSString stringWithUTF8String:name] ?: @"invalid-type-name" : @"empty-type-name";
}

__attribute__((used, noinline))
static void diagPythonAfter(uintptr_t self, uintptr_t stream, uintptr_t outSlot,
                            uintptr_t returnValue, uint64_t sequence) {
    (void)self;
    PythonTraceEntry entry = {0};
    os_unfair_lock_lock(&gPythonTraceLock);
    entry = gPythonTraceEntries[sequence % (sizeof(gPythonTraceEntries) / sizeof(gPythonTraceEntries[0]))];
    os_unfair_lock_unlock(&gPythonTraceLock);

    uintptr_t cursorAfter = 0, endAfter = 0;
    uint8_t errorAfter = 0;
    BOOL validAfter = readPythonStreamState(stream, &cursorAfter, &endAfter, &errorAfter);
    uintptr_t consumed = validAfter && entry.valid && cursorAfter >= entry.cursor
        ? cursorAfter - entry.cursor : 0;
    uintptr_t resultObject = 0;
    BOOL outputReadable = outSlot && safeReadMemory(outSlot, &resultObject, sizeof(resultObject));
    NSString *typeName = outputReadable ? pythonObjectTypeName(resultObject) : @"out-slot-unreadable";
    BOOL failedUnpickle = [typeName rangeOfString:@"FailedUnpickle" options:NSCaseInsensitiveSearch].location != NSNotFound;
    BOOL typeReadable = resultObject && ![typeName containsString:@"unreadable"] &&
        ![typeName isEqualToString:@"empty-type-name"] &&
        ![typeName isEqualToString:@"invalid-type-name"];
    diagWrite([NSString stringWithFormat:
        @"PythonDataType::createFromStream #%llu after return_x0=0x%lx cursor=0x%lx consumed=%llu remaining=%llu error=%u outObject=0x%lx outReadable=%d objectType=%@ result=%@",
        (unsigned long long)sequence, (unsigned long)returnValue,
        (unsigned long)cursorAfter, (unsigned long long)consumed,
        (unsigned long long)(validAfter && endAfter >= cursorAfter ? endAfter - cursorAfter : 0),
        errorAfter, (unsigned long)resultObject, outputReadable ? 1 : 0,
        typeName, failedUnpickle ? @"FailedUnpickle" : (typeReadable ? @"valid-PyObject" : (resultObject ? @"non-null-type-unverified" : @"null-PyObject"))]);
}

__attribute__((naked)) static void diagPythonCreateFromStream(void) {
    __asm__ volatile(
        "sub sp, sp, #0x70\n"
        "stp x0, x1, [sp, #0x00]\n"
        "stp x2, x3, [sp, #0x10]\n"
        "stp x4, x5, [sp, #0x20]\n"
        "stp x6, x7, [sp, #0x30]\n"
        "str x8, [sp, #0x40]\n"
        "stp x29, x30, [sp, #0x60]\n"
        "mov x29, sp\n"
        "ldr x0, [sp, #0x00]\n"
        "ldr x1, [sp, #0x08]\n"
        "ldr x2, [sp, #0x40]\n"
        "bl _diagPythonBefore\n"
        "str x0, [sp, #0x48]\n"
        "ldp x0, x1, [sp, #0x00]\n"
        "ldp x2, x3, [sp, #0x10]\n"
        "ldp x4, x5, [sp, #0x20]\n"
        "ldp x6, x7, [sp, #0x30]\n"
        "ldr x8, [sp, #0x40]\n"
        "adrp x16, _gOriginalPythonDataTypeCreateFromStream@PAGE\n"
        "ldr x16, [x16, _gOriginalPythonDataTypeCreateFromStream@PAGEOFF]\n"
        "blr x16\n"
        "str x0, [sp, #0x50]\n"
        "str x1, [sp, #0x58]\n"
        "ldr x0, [sp, #0x00]\n"
        "ldr x1, [sp, #0x08]\n"
        "ldr x2, [sp, #0x40]\n"
        "ldr x3, [sp, #0x50]\n"
        "ldr x4, [sp, #0x48]\n"
        "bl _diagPythonAfter\n"
        "ldr x0, [sp, #0x50]\n"
        "ldr x1, [sp, #0x58]\n"
        "ldp x29, x30, [sp, #0x60]\n"
        "add sp, sp, #0x70\n"
        "ret\n");
}

static BOOL isPcIndependentPrologue(const struct mach_header_64 *header, uintptr_t rva) {
    if (!header || (uintptr_t)header > UINTPTR_MAX - rva) return NO;
    uint32_t insns[4] = {0};
    if (!safeReadMemory((uintptr_t)header + rva, insns, sizeof(insns))) return NO;
    for (size_t i = 0; i < 4; ++i) {
        uint32_t op = insns[i];
        if ((op & 0x1f000000u) == 0x10000000u) return NO; // adr / adrp
        if ((op & 0x7c000000u) == 0x14000000u) return NO; // b / bl
        if ((op & 0x7e000000u) == 0x34000000u) return NO; // cbz / cbnz
        if ((op & 0x7e000000u) == 0x36000000u) return NO; // tbz / tbnz
        if ((op & 0x3b000000u) == 0x18000000u) return NO; // ldr literal
        if ((op & 0xff000010u) == 0x54000000u) return NO; // b.cond
    }
    return YES;
}
#endif // ENABLE_HEAVY_TRACE

static void diagWrite(NSString *message) {
    @autoreleasepool {
        if (!gDiagPath) {
            NSArray<NSString *> *dirs = NSSearchPathForDirectoriesInDomains(
                NSDocumentDirectory, NSUserDomainMask, YES);
            NSString *documents = dirs.firstObject ?: NSHomeDirectory();
            gDiagPath = [documents stringByAppendingPathComponent:@"client_diag.log"];
        }
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], message ?: @""];
        NSData *bytes = [line dataUsingEncoding:NSUTF8StringEncoding];
        os_unfair_lock_lock(&gFileLock);
        if (![[NSFileManager defaultManager] fileExistsAtPath:gDiagPath]) {
            [[NSFileManager defaultManager] createFileAtPath:gDiagPath contents:nil attributes:nil];
        }
        NSFileHandle *file = [NSFileHandle fileHandleForWritingAtPath:gDiagPath];
        if (file) {
            @try {
                [file seekToEndOfFile];
                [file writeData:bytes];
                [file closeFile];
            } @catch (__unused NSException *exception) {
                [file closeFile];
            }
        }
        os_unfair_lock_unlock(&gFileLock);
    }
}

static NSString *hexBytes(const uint8_t *bytes, size_t length) {
    if (!bytes || !length) return @"";
    NSMutableString *out = [NSMutableString stringWithCapacity:length * 2];
    for (size_t i = 0; i < length; ++i) [out appendFormat:@"%02x", bytes[i]];
    return out;
}

static const struct mach_header_64 *findMainExecutableHeader(void) {
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t index = 0; index < imageCount; ++index) {
        const struct mach_header *candidate = _dyld_get_image_header(index);
        if (candidate && candidate->magic == MH_MAGIC_64 &&
            candidate->filetype == MH_EXECUTE) {
            return (const struct mach_header_64 *)candidate;
        }
    }
    return NULL;
}

static BOOL clientUUIDMatches(const struct mach_header_64 *header) {
    if (!header || header->magic != MH_MAGIC_64 || header->filetype != MH_EXECUTE) return NO;
    const uint8_t *cursor = (const uint8_t *)(header + 1);
    const uint8_t *end = cursor + header->sizeofcmds;
    for (uint32_t i = 0; i < header->ncmds && cursor + sizeof(struct load_command) <= end; ++i) {
        const struct load_command *cmd = (const struct load_command *)cursor;
        if (cmd->cmdsize < sizeof(struct load_command) || cursor + cmd->cmdsize > end) return NO;
        if (cmd->cmd == LC_UUID && cmd->cmdsize >= sizeof(struct uuid_command)) {
            const struct uuid_command *uuid = (const struct uuid_command *)cmd;
            return memcmp(uuid->uuid, kExpectedClientUUID, sizeof(kExpectedClientUUID)) == 0;
        }
        cursor += cmd->cmdsize;
    }
    return NO;
}

static BOOL hookPrologueMatches(const struct mach_header_64 *header,
                                uintptr_t rva,
                                const uint8_t *expected,
                                size_t expectedLength) {
    if (!header || !expected || expectedLength == 0 ||
        (uintptr_t)header > UINTPTR_MAX - rva) return NO;
    const uint8_t *target = (const uint8_t *)((uintptr_t)header + rva);
    return memcmp(target, expected, expectedLength) == 0;
}

static void writeAbsoluteBranch(uint8_t out[kArm64PatchSize], uintptr_t destination) {
    const uint32_t ldrX17Literal = 0x58000051;
    const uint32_t brX17 = 0xd61f0220;
    memcpy(out, &ldrX17Literal, sizeof(ldrX17Literal));
    memcpy(out + 4, &brX17, sizeof(brX17));
    memcpy(out + 8, &destination, sizeof(destination));
}

static void *installArm64InlineHook(void *target, void *replacement, const char *name) {
    if (!target || !replacement) return NULL;
    vm_address_t trampoline = 0;
    kern_return_t kr = vm_allocate(mach_task_self(), &trampoline, vm_page_size, VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS) {
        diagWrite([NSString stringWithFormat:@"hook %s: trampoline allocation failed (%d)", name, kr]);
        return NULL;
    }

    uint8_t *trampolineBytes = (uint8_t *)(uintptr_t)trampoline;
    memcpy(trampolineBytes, target, kArm64PatchSize);
    uint8_t returnBranch[kArm64PatchSize];
    writeAbsoluteBranch(returnBranch, (uintptr_t)target + kArm64PatchSize);
    memcpy(trampolineBytes + kArm64PatchSize, returnBranch, sizeof(returnBranch));
    sys_icache_invalidate(trampolineBytes, kArm64PatchSize * 2);
    kr = vm_protect(mach_task_self(), trampoline, vm_page_size, FALSE,
                    VM_PROT_READ | VM_PROT_EXECUTE);
    if (kr != KERN_SUCCESS) {
        vm_deallocate(mach_task_self(), trampoline, vm_page_size);
        diagWrite([NSString stringWithFormat:@"hook %s: executable trampoline protection failed (%d)", name, kr]);
        return NULL;
    }

    uintptr_t pageSize = vm_page_size;
    uintptr_t targetPage = (uintptr_t)target & ~(pageSize - 1);
    uintptr_t patchEnd = ((uintptr_t)target + kArm64PatchSize + pageSize - 1) & ~(pageSize - 1);
    vm_size_t protectLength = (vm_size_t)(patchEnd - targetPage);
    kr = vm_protect(mach_task_self(), targetPage, protectLength, FALSE,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        vm_deallocate(mach_task_self(), trampoline, vm_page_size);
        diagWrite([NSString stringWithFormat:@"hook %s: target page not writable (%d); hook skipped", name, kr]);
        return NULL;
    }

    uint8_t branch[kArm64PatchSize];
    writeAbsoluteBranch(branch, (uintptr_t)replacement);
    memcpy(target, branch, sizeof(branch));
    sys_icache_invalidate(target, sizeof(branch));
    kr = vm_protect(mach_task_self(), targetPage, protectLength, FALSE,
                    VM_PROT_READ | VM_PROT_EXECUTE);
    if (kr != KERN_SUCCESS) {
        diagWrite([NSString stringWithFormat:@"hook %s: patched but RX restore failed (%d)", name, kr]);
    } else {
        const struct mach_header_64 *mainHeader = findMainExecutableHeader();
        uintptr_t imageBase = (uintptr_t)mainHeader;
        uintptr_t rva = imageBase && (uintptr_t)target >= imageBase
            ? (uintptr_t)target - imageBase : 0;
        diagWrite([NSString stringWithFormat:@"hook %s: installed at RVA 0x%lx", name,
                   (unsigned long)rva]);
    }
    return (void *)(uintptr_t)trampoline;
}

static ssize_t diagRecvfrom(int fd, void *buffer, size_t length, int flags,
                            struct sockaddr *address, socklen_t *addressLength) {
    ssize_t received = gOriginalRecvfrom
        ? gOriginalRecvfrom(fd, buffer, length, flags, address, addressLength)
        : -1;
    if (received >= 12 && address && address->sa_family == AF_INET) {
        const struct sockaddr_in *peer = (const struct sockaddr_in *)address;
        if (ntohs(peer->sin_port) == 20013) {
            const uint8_t *packet = (const uint8_t *)buffer;
            uint32_t replyID = 0;
            uint8_t status = 0xff;
            if (received >= 12 && packet[2] == 0xff) {
                memcpy(&replyID, packet + 7, sizeof(replyID));
                status = packet[11];
            }
            size_t appPayloadLength = received >= 11 ? (size_t)received - 11 : 0;
            os_unfair_lock_lock(&gRxLock);
            gLastLoginReply.datagramLength = (size_t)received;
            gLastLoginReply.mercuryPayloadLength = appPayloadLength;
            gLastLoginReply.replyID = replyID;
            gLastLoginReply.status = status;
            gLastLoginReply.receivedAt = CFAbsoluteTimeGetCurrent();
            gLastLoginReply.valid = YES;
            os_unfair_lock_unlock(&gRxLock);
            diagWrite([NSString stringWithFormat:
                @"LoginApp RX udp_len=%zd mercury_payload_len=%zu status=0x%02x replyID=0x%08x",
                received, appPayloadLength, status, replyID]);
        }
    }
    return received;
}

static void diagOnLoginReply(void *self, void *stream) {
    @autoreleasepool {
        if (gOriginalOnLoginReply) gOriginalOnLoginReply(self, stream);

        uint8_t status = 0xff;
        uint8_t addressPrefix[8] = {0};
        if (self) {
            const uint8_t *object = (const uint8_t *)self;
            memcpy(&status, object + 0x65, sizeof(status));
            memcpy(addressPrefix, object + 0x50, sizeof(addressPrefix));
        }

        struct {
            size_t datagramLength;
            size_t mercuryPayloadLength;
            uint32_t replyID;
            uint8_t wireStatus;
            CFAbsoluteTime receivedAt;
            BOOL valid;
        } rx;
        os_unfair_lock_lock(&gRxLock);
        rx.datagramLength = gLastLoginReply.datagramLength;
        rx.mercuryPayloadLength = gLastLoginReply.mercuryPayloadLength;
        rx.replyID = gLastLoginReply.replyID;
        rx.wireStatus = gLastLoginReply.status;
        rx.receivedAt = gLastLoginReply.receivedAt;
        rx.valid = gLastLoginReply.valid;
        gLastLoginReply.valid = NO;
        os_unfair_lock_unlock(&gRxLock);

        uint16_t port = (uint16_t)(((uint16_t)addressPrefix[4] << 8) | addressPrefix[5]);
        char parsedIP[INET_ADDRSTRLEN] = "unavailable";
        inet_ntop(AF_INET, addressPrefix, parsedIP, sizeof(parsedIP));
        double ageMs = rx.valid ? (CFAbsoluteTimeGetCurrent() - rx.receivedAt) * 1000.0 : -1.0;
        diagWrite([NSString stringWithFormat:
            @"LoginHandler::onLoginReply parsed_status=0x%02x wire_status=0x%02x udp_len=%zu mercury_payload_len=%zu replyID=0x%08x address_bytes=%@ ip=%s port_be=%u reserved=%02x%02x rx_age_ms=%.1f",
            status, rx.valid ? rx.wireStatus : 0xff,
            rx.valid ? rx.datagramLength : 0,
            rx.valid ? rx.mercuryPayloadLength : 0,
            rx.valid ? rx.replyID : 0,
            hexBytes(addressPrefix, sizeof(addressPrefix)), parsedIP, port,
            addressPrefix[6], addressPrefix[7], ageMs]);
    }
}

typedef struct {
    const char *data;
    size_t size;
    size_t cap;
} FakeStdString;

static BOOL diagPublicKeySetKey(void *self, const void *stringObject) {
    @autoreleasepool {
        const uint8_t *object = (const uint8_t *)stringObject;
        const uint8_t *keyBytes = NULL;
        size_t keyLength = 0;
        if (object) {
            int8_t marker = 0;
            memcpy(&marker, object + 0x17, sizeof(marker));
            if (marker < 0) {
                memcpy(&keyBytes, object, sizeof(keyBytes));
                memcpy(&keyLength, object + 8, sizeof(keyLength));
            } else {
                keyLength = (uint8_t)marker;
                keyBytes = object;
            }
        }

        size_t overrideLen = strlen(kEmulatorPublicKeyPEM);
        if (keyBytes && keyLength > 100 && overrideLen > 100) {
            FakeStdString fake = {
                .data = kEmulatorPublicKeyPEM,
                .size = overrideLen,
                .cap = (overrideLen + 1) | ((size_t)1 << (sizeof(size_t) * 8 - 1))
            };
            uint8_t digest[CC_SHA256_DIGEST_LENGTH] = {0};
            CC_SHA256(kEmulatorPublicKeyPEM, (CC_LONG)overrideLen, digest);
            BOOL result = gOriginalPublicKeySetKey
                ? gOriginalPublicKeySetKey(self, &fake) : NO;
            diagWrite([NSString stringWithFormat:
                @"PublicKeyCipher::setKey OVERRIDE length=%zu sha256=%@ result=%d",
                overrideLen, hexBytes(digest, sizeof(digest)), result ? 1 : 0]);
            return result;
        }

        BOOL result = gOriginalPublicKeySetKey
            ? gOriginalPublicKeySetKey(self, stringObject) : NO;
        diagWrite([NSString stringWithFormat:
            @"PublicKeyCipher::setKey passthrough length=%zu result=%d",
            keyLength, result ? 1 : 0]);
        return result;
    }
}

static BOOL installBinaryHooks(void) {
    const struct mach_header_64 *header = findMainExecutableHeader();
    if (!header) {
        diagWrite(@"main executable image not found; internal RVA hooks skipped");
        return NO;
    }

    BOOL uuidMatches = clientUUIDMatches(header);
    BOOL loginReplyMatches = hookPrologueMatches(
        header, kLoginHandlerOnLoginReplyRVA,
        kLoginReplyPrologue, sizeof(kLoginReplyPrologue));
    BOOL publicKeySetMatches = hookPrologueMatches(
        header, kPublicKeyCipherSetKeyRVA,
        kPublicKeySetKeyPrologue, sizeof(kPublicKeySetKeyPrologue));

    if (!uuidMatches) {
        diagWrite(@"LC_UUID differs; exact hook-site instruction signatures match, using validated RVA fallback");
    }

    uintptr_t imageBase = (uintptr_t)header;
    if (loginReplyMatches) {
        gOriginalOnLoginReply = installArm64InlineHook(
            (void *)(imageBase + kLoginHandlerOnLoginReplyRVA), (void *)diagOnLoginReply,
            "LoginHandler::onLoginReply");
    }
    if (publicKeySetMatches) {
        gOriginalPublicKeySetKey = installArm64InlineHook(
            (void *)(imageBase + kPublicKeyCipherSetKeyRVA), (void *)diagPublicKeySetKey,
            "PublicKeyCipher::setKey");
    }

#if ENABLE_HEAVY_TRACE
    BOOL pythonCreateMatches = hookPrologueMatches(
        header, kPythonDataTypeCreateFromStreamRVA,
        kPythonDataTypeCreateFromStreamPrologue,
        sizeof(kPythonDataTypeCreateFromStreamPrologue));
    BOOL dataDispatchMatches = hookPrologueMatches(
        header, kDataDescriptionCreateFromStreamThunkRVA,
        kDataDescriptionCreateFromStreamThunkPrologue,
        sizeof(kDataDescriptionCreateFromStreamThunkPrologue));
    BOOL resolvePlayerMatches = hookPrologueMatches(
        header, kResolvePlayerHelperRVA,
        kResolvePlayerHelperPrologue,
        sizeof(kResolvePlayerHelperPrologue));

    if (pythonCreateMatches) {
        gOriginalPythonDataTypeCreateFromStream = installArm64InlineHook(
            (void *)(imageBase + kPythonDataTypeCreateFromStreamRVA),
            (void *)diagPythonCreateFromStream,
            "PythonDataType::createFromStream");
    }
    if (dataDispatchMatches) {
        gOriginalDataDescriptionCreateFromStreamThunk = installArm64InlineHook(
            (void *)(imageBase + kDataDescriptionCreateFromStreamThunkRVA),
            (void *)diagDataDescriptionCreateFromStreamThunk,
            "DataDescription::DataType createFromStream dispatch");
    }
    if (resolvePlayerMatches) {
        gOriginalResolvePlayerHelper = installArm64InlineHook(
            (void *)(imageBase + kResolvePlayerHelperRVA),
            (void *)diagResolvePlayerHelperThunk,
            "DIAG_007 resolvePlayerHelper");
    } else {
        diagWrite(@"DIAG_007 resolvePlayerHelper hook skipped: instruction signature mismatch");
    }

    uint8_t setPlayerBytes[16] = {0};
    safeReadMemory(imageBase + kSetPlayerRVA, setPlayerBytes, sizeof(setPlayerBytes));
    if (isPcIndependentPrologue(header, kSetPlayerRVA)) {
        gOriginalSetPlayer = installArm64InlineHook(
            (void *)(imageBase + kSetPlayerRVA),
            (void *)diagSetPlayerThunk,
            "DIAG_007 Player::setPlayer");
    } else {
        diagWrite([NSString stringWithFormat:
            @"DIAG_007 Player::setPlayer hook skipped (PC-relative prologue=%@)",
            hexBytes(setPlayerBytes, sizeof(setPlayerBytes))]);
    }

    return gOriginalOnLoginReply || gOriginalPublicKeySetKey ||
        gOriginalPythonDataTypeCreateFromStream ||
        gOriginalDataDescriptionCreateFromStreamThunk ||
        gOriginalResolvePlayerHelper || gOriginalSetPlayer;
#else
    diagWrite(@"Heavy trace hooks (Python, DIAG_006, DIAG_007) disabled for controlled test");
    return gOriginalOnLoginReply || gOriginalPublicKeySetKey;
#endif
}

__attribute__((constructor))
static void initialize_debug_hook(void) {
    @autoreleasepool {
        diagWrite([NSString stringWithFormat:@"%s loaded; output=%@", kDiagBuild,
                   [[NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject]
                    stringByAppendingPathComponent:@"client_diag.log"] ?: @"Documents/client_diag.log"]);
        struct rebinding rebinding = {
            .name = "recvfrom",
            .replacement = (void *)diagRecvfrom,
            .replaced = (void **)&gOriginalRecvfrom
        };
        rebind_symbols(&rebinding, 1);
        diagWrite([NSString stringWithFormat:@"recvfrom hook %@", gOriginalRecvfrom ? @"armed" : @"unavailable"]);
        installBinaryHooks();
    }
}
