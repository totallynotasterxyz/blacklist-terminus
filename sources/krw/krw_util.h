#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

BOOL krw_is_kernel_address(uint64_t address);
// Returns true when all `size` bytes, starting at `address`, are in the
// canonical kernel address range. A zero-byte range touches no memory.
BOOL krw_is_kernel_range(uint64_t address, size_t size);
uint64_t krw_canonical_pointer(uint64_t raw, uint32_t bits);
uint64_t krw_access_pointer(uint64_t raw, uint32_t bits);
/// BLACKLIST//27: YES on MIE-tier machines (A19/A19 Pro: iPhone18,*;
/// presumed iPhone19,*), where bits 59:56 of a live kernel pointer carry a
/// real EMTE allocation tag the CPU checks on dereference. On non-MIE
/// 42-bit kernels (e.g. M1 iPad) that nibble is a stale logical tag and
/// re-merging it rebuilds a non-canonical address that faults — see
/// upstream PR#65 vs. the kolbicz/Cyanide `gKernelUsesMTE` gate, which
/// this mirrors. Tag preservation in krw_access_pointer is gated on this.
BOOL krw_kernel_uses_mte(void);
uint32_t krw_pid_hash(uint32_t pid);
NSString* krw_hex(uint64_t value);

uint32_t krw_read_u32(NSData* data, NSUInteger offset);
BOOL krw_write_u32(NSMutableData* data, NSUInteger offset, uint32_t value);
BOOL krw_write_u64(NSMutableData* data, NSUInteger offset, uint64_t value);

NS_ASSUME_NONNULL_END
