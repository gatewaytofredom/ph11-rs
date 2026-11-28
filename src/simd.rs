//! Runtime-dispatched SIMD kernels for HTTP/1.1 byte scanning, validation, and case folding.
//! Supports x86_64 AVX2 (runtime cpuid), x86_64 SSE2 baseline, ARM64 NEON, and scalar fallback.

/// Lookup table for HTTP token characters (RFC 7230 `tchar`):
/// `!#$%&'*+-.^_`|~0-9a-zA-Z`
const TCHAR_TABLE: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = b'0' as usize;
    while i <= b'9' as usize {
        t[i] = true;
        i += 1;
    }
    i = b'A' as usize;
    while i <= b'Z' as usize {
        t[i] = true;
        i += 1;
    }
    i = b'a' as usize;
    while i <= b'z' as usize {
        t[i] = true;
        i += 1;
    }
    let specials = b"!#$%&'*+-.^_`|~";
    let mut s = 0;
    while s < specials.len() {
        t[specials[s] as usize] = true;
        s += 1;
    }
    t
};

#[inline]
pub fn is_tchar(b: u8) -> bool {
    TCHAR_TABLE[b as usize]
}

#[inline]
pub fn is_vchar(b: u8) -> bool {
    (0x21..=0x7E).contains(&b)
}

#[inline]
pub fn is_field_vchar(b: u8) -> bool {
    // Matches h11's `[^\x00\s]` on bytes: excludes NUL (0x00), HTAB..CR (0x09..=0x0D), SP (0x20).
    b != 0x00 && !(0x09..=0x0D).contains(&b) && b != 0x20
}

#[inline]
pub fn is_field_value_inner(b: u8) -> bool {
    // Inner bytes of non-empty field_value: `field_vchar` or SP (0x20) or HTAB (0x09).
    // Excludes NUL (0x00) and LF/VT/FF/CR (0x0A..=0x0D).
    b != 0x00 && !(0x0A..=0x0D).contains(&b)
}

/// Scalar implementation of finding the first `b'\n'` byte.
#[inline]
pub fn find_byte_scalar(haystack: &[u8], needle: u8) -> Option<usize> {
    haystack.iter().position(|&b| b == needle)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
// SAFETY: Caller guarantees x86_64 target (SSE2 is baseline on all x86_64 CPUs).
unsafe fn find_byte_sse2(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::x86_64::*;
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let mut i = 0;
    // SAFETY: i8 cast preserves bit pattern for byte-wise equality comparison.
    let target = _mm_set1_epi8(needle as i8);
    while i + 16 <= len {
        // SAFETY: i + 16 <= len guarantees 16 readable bytes at ptr.add(i).
        let chunk = _mm_loadu_si128(ptr.add(i) as *const __m128i);
        let eq = _mm_cmpeq_epi8(chunk, target);
        let mask = _mm_movemask_epi8(eq) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 16;
    }
    find_byte_scalar(&haystack[i..], needle).map(|pos| i + pos)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
// SAFETY: Caller must verify `is_x86_feature_detected!("avx2")` before invoking.
unsafe fn find_byte_avx2(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::x86_64::*;
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let mut i = 0;
    // SAFETY: i8 cast preserves bit pattern for byte-wise equality comparison.
    let target = _mm256_set1_epi8(needle as i8);
    while i + 32 <= len {
        // SAFETY: i + 32 <= len guarantees 32 readable bytes at ptr.add(i).
        let chunk = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
        let eq = _mm256_cmpeq_epi8(chunk, target);
        let mask = _mm256_movemask_epi8(eq) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 32;
    }
    // SAFETY: SSE2 is baseline on x86_64; handles remaining < 32 bytes.
    find_byte_sse2(&haystack[i..], needle).map(|pos| i + pos)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
// SAFETY: Caller guarantees aarch64 target where NEON is always available.
unsafe fn find_byte_neon(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::aarch64::*;
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let mut i = 0;
    let target = vdupq_n_u8(needle);
    while i + 16 <= len {
        // SAFETY: i + 16 <= len guarantees 16 readable bytes at ptr.add(i).
        let chunk = vld1q_u8(ptr.add(i));
        let eq = vceqq_u8(chunk, target);
        if vmaxvq_u8(eq) != 0 {
            for j in 0..16 {
                if *ptr.add(i + j) == needle {
                    return Some(i + j);
                }
            }
        }
        i += 16;
    }
    find_byte_scalar(&haystack[i..], needle).map(|pos| i + pos)
}

/// Find the first occurrence of `needle` in `haystack` using runtime-dispatched SIMD.
#[inline]
pub fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        if haystack.len() >= 32 && is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime cpuid check confirmed AVX2 support.
            return unsafe { find_byte_avx2(haystack, needle) };
        }
        if haystack.len() >= 16 {
            // SAFETY: SSE2 is baseline on x86_64.
            return unsafe { find_byte_sse2(haystack, needle) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if haystack.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64.
            return unsafe { find_byte_neon(haystack, needle) };
        }
    }
    find_byte_scalar(haystack, needle)
}

/// Scalar implementation of finding the first `\r\n` in `haystack`.
#[cfg(test)]
#[inline]
pub fn find_crlf_scalar(haystack: &[u8]) -> Option<usize> {
    let mut offset = 0;
    while offset + 1 < haystack.len() {
        let pos = find_byte_scalar(&haystack[offset..haystack.len() - 1], b'\r')?;
        let idx = offset + pos;
        if haystack[idx + 1] == b'\n' {
            return Some(idx);
        }
        offset = idx + 1;
    }
    None
}

/// Find first `\r\n` in `haystack` using runtime-dispatched SIMD.
#[inline]
pub fn find_crlf(haystack: &[u8]) -> Option<usize> {
    let mut offset = 0;
    while offset + 1 < haystack.len() {
        let pos = find_byte(&haystack[offset..haystack.len() - 1], b'\r')?;
        let idx = offset + pos;
        if haystack[idx + 1] == b'\n' {
            return Some(idx);
        }
        offset = idx + 1;
    }
    None
}

/// Find first `\n\r?\n` blank-line separator, returning `(start, end)`.
#[cfg(test)]
#[inline]
pub fn find_blank_line_scalar(haystack: &[u8]) -> Option<(usize, usize)> {
    let mut offset = 0;
    while offset + 1 < haystack.len() {
        let pos = find_byte_scalar(&haystack[offset..], b'\n')?;
        let idx = offset + pos;
        if idx + 1 < haystack.len() && haystack[idx + 1] == b'\n' {
            return Some((idx, idx + 2));
        }
        if idx + 2 < haystack.len() && haystack[idx + 1] == b'\r' && haystack[idx + 2] == b'\n' {
            return Some((idx, idx + 3));
        }
        offset = idx + 1;
    }
    None
}

/// Find first `\n\r?\n` blank-line separator using runtime-dispatched SIMD, returning `(start, end)`.
#[inline]
pub fn find_blank_line(haystack: &[u8]) -> Option<(usize, usize)> {
    let mut offset = 0;
    while offset + 1 < haystack.len() {
        let pos = find_byte(&haystack[offset..], b'\n')?;
        let idx = offset + pos;
        if idx + 1 < haystack.len() && haystack[idx + 1] == b'\n' {
            return Some((idx, idx + 2));
        }
        if idx + 2 < haystack.len() && haystack[idx + 1] == b'\r' && haystack[idx + 2] == b'\n' {
            return Some((idx, idx + 3));
        }
        offset = idx + 1;
    }
    None
}

/// Scalar validation of HTTP token (`1*tchar`).
#[inline]
pub fn validate_token_scalar(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| is_tchar(b))
}

/// Validate HTTP token (`1*tchar`).
#[inline]
pub fn validate_token(bytes: &[u8]) -> bool {
    validate_token_scalar(bytes)
}

/// Scalar validation of HTTP `1*vchar` (`0x21..=0x7E`).
#[inline]
pub fn validate_vchar_scalar(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| is_vchar(b))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
// SAFETY: Caller guarantees x86_64 target (SSE2 is baseline).
unsafe fn validate_vchar_sse2(bytes: &[u8]) -> bool {
    use std::arch::x86_64::*;
    if bytes.is_empty() {
        return false;
    }
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0;
    // Signed comparison: (b ^ 0x80) < (0x21 ^ 0x80) or (b ^ 0x80) > (0x7E ^ 0x80)
    // Equivalently for ASCII 0x21..=0x7E: (b - 0x21) <= (0x7E - 0x21 = 0x5D) unsigned.
    // Using signed bias: bias = 0x80u8, lo = (0x21 ^ 0x80) as i8 = -95, hi = (0x7E ^ 0x80) as i8 = -2.
    let xor80 = _mm_set1_epi8(-128i8);
    let lo_bound = _mm_set1_epi8((0x21u8 ^ 0x80) as i8);
    let hi_bound = _mm_set1_epi8((0x7Eu8 ^ 0x80) as i8);
    while i + 16 <= len {
        // SAFETY: i + 16 <= len guarantees 16 readable bytes at ptr.add(i).
        let v = _mm_loadu_si128(ptr.add(i) as *const __m128i);
        let biased = _mm_xor_si128(v, xor80);
        let too_low = _mm_cmplt_epi8(biased, lo_bound);
        let too_high = _mm_cmpgt_epi8(biased, hi_bound);
        let bad = _mm_or_si128(too_low, too_high);
        if _mm_movemask_epi8(bad) != 0 {
            return false;
        }
        i += 16;
    }
    bytes[i..].iter().all(|&b| is_vchar(b))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
// SAFETY: Caller must verify `is_x86_feature_detected!("avx2")` before invoking.
unsafe fn validate_vchar_avx2(bytes: &[u8]) -> bool {
    use std::arch::x86_64::*;
    if bytes.is_empty() {
        return false;
    }
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0;
    let xor80 = _mm256_set1_epi8(-128i8);
    let lo_bound = _mm256_set1_epi8((0x21u8 ^ 0x80) as i8);
    let hi_bound = _mm256_set1_epi8((0x7Eu8 ^ 0x80) as i8);
    while i + 32 <= len {
        // SAFETY: i + 32 <= len guarantees 32 readable bytes at ptr.add(i).
        let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
        let biased = _mm256_xor_si256(v, xor80);
        let too_low = _mm256_cmpgt_epi8(lo_bound, biased);
        let too_high = _mm256_cmpgt_epi8(biased, hi_bound);
        let bad = _mm256_or_si256(too_low, too_high);
        if _mm256_movemask_epi8(bad) != 0 {
            return false;
        }
        i += 32;
    }
    // SAFETY: SSE2 is baseline on x86_64.
    validate_vchar_sse2(&bytes[i..]) || bytes[i..].is_empty()
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
// SAFETY: Caller guarantees aarch64 target where NEON is baseline.
unsafe fn validate_vchar_neon(bytes: &[u8]) -> bool {
    use std::arch::aarch64::*;
    if bytes.is_empty() {
        return false;
    }
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0;
    let lo = vdupq_n_u8(0x21);
    let hi = vdupq_n_u8(0x7E);
    while i + 16 <= len {
        // SAFETY: i + 16 <= len guarantees 16 readable bytes at ptr.add(i).
        let v = vld1q_u8(ptr.add(i));
        let too_low = vcltq_u8(v, lo);
        let too_high = vcgtq_u8(v, hi);
        let bad = vorrq_u8(too_low, too_high);
        if vmaxvq_u8(bad) != 0 {
            return false;
        }
        i += 16;
    }
    bytes[i..].iter().all(|&b| is_vchar(b))
}

/// Validate `1*vchar` (`0x21..=0x7E`) using runtime-dispatched SIMD.
#[inline]
pub fn validate_vchar(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if bytes.len() >= 32 && is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime cpuid check confirmed AVX2 support.
            return unsafe { validate_vchar_avx2(bytes) };
        }
        if bytes.len() >= 16 {
            // SAFETY: SSE2 is baseline on x86_64.
            return unsafe { validate_vchar_sse2(bytes) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if bytes.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64.
            return unsafe { validate_vchar_neon(bytes) };
        }
    }
    validate_vchar_scalar(bytes)
}

/// Scalar validation of `h11` `field_value`.
#[cfg(test)]
#[inline]
pub fn validate_field_value_scalar(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if !is_field_vchar(bytes[0]) || !is_field_vchar(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_field_value_inner(b))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
// SAFETY: Caller guarantees x86_64 target (SSE2 is baseline).
unsafe fn validate_field_value_inner_sse2(bytes: &[u8]) -> bool {
    use std::arch::x86_64::*;
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0;
    let zero = _mm_setzero_si128();
    let xor80 = _mm_set1_epi8(-128i8);
    let lo_ctrl = _mm_set1_epi8((0x0Au8 ^ 0x80) as i8);
    let hi_ctrl = _mm_set1_epi8((0x0Du8 ^ 0x80) as i8);
    while i + 16 <= len {
        // SAFETY: i + 16 <= len guarantees 16 readable bytes at ptr.add(i).
        let v = _mm_loadu_si128(ptr.add(i) as *const __m128i);
        let is_nul = _mm_cmpeq_epi8(v, zero);
        let biased = _mm_xor_si128(v, xor80);
        // Check 0x0A <= b <= 0x0D: !(b < 0x0A) && !(b > 0x0D)
        let lt_lo = _mm_cmplt_epi8(biased, lo_ctrl);
        let gt_hi = _mm_cmpgt_epi8(biased, hi_ctrl);
        let not_ctrl = _mm_or_si128(lt_lo, gt_hi);
        let is_ctrl = _mm_andnot_si128(not_ctrl, _mm_set1_epi8(-1));
        let bad = _mm_or_si128(is_nul, is_ctrl);
        if _mm_movemask_epi8(bad) != 0 {
            return false;
        }
        i += 16;
    }
    bytes[i..].iter().all(|&b| is_field_value_inner(b))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
// SAFETY: Caller must verify `is_x86_feature_detected!("avx2")` before invoking.
unsafe fn validate_field_value_inner_avx2(bytes: &[u8]) -> bool {
    use std::arch::x86_64::*;
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0;
    let zero = _mm256_setzero_si256();
    let xor80 = _mm256_set1_epi8(-128i8);
    let lo_ctrl = _mm256_set1_epi8((0x0Au8 ^ 0x80) as i8);
    let hi_ctrl = _mm256_set1_epi8((0x0Du8 ^ 0x80) as i8);
    while i + 32 <= len {
        // SAFETY: i + 32 <= len guarantees 32 readable bytes at ptr.add(i).
        let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
        let is_nul = _mm256_cmpeq_epi8(v, zero);
        let biased = _mm256_xor_si256(v, xor80);
        let lt_lo = _mm256_cmpgt_epi8(lo_ctrl, biased);
        let gt_hi = _mm256_cmpgt_epi8(biased, hi_ctrl);
        let not_ctrl = _mm256_or_si256(lt_lo, gt_hi);
        let is_ctrl = _mm256_andnot_si256(not_ctrl, _mm256_set1_epi8(-1));
        let bad = _mm256_or_si256(is_nul, is_ctrl);
        if _mm256_movemask_epi8(bad) != 0 {
            return false;
        }
        i += 32;
    }
    // SAFETY: SSE2 is baseline on x86_64.
    validate_field_value_inner_sse2(&bytes[i..])
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
// SAFETY: Caller guarantees aarch64 target where NEON is baseline.
unsafe fn validate_field_value_inner_neon(bytes: &[u8]) -> bool {
    use std::arch::aarch64::*;
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0;
    let zero = vdupq_n_u8(0);
    let lo = vdupq_n_u8(0x0A);
    let hi = vdupq_n_u8(0x0D);
    while i + 16 <= len {
        // SAFETY: i + 16 <= len guarantees 16 readable bytes at ptr.add(i).
        let v = vld1q_u8(ptr.add(i));
        let is_nul = vceqq_u8(v, zero);
        let ge_lo = vcgeq_u8(v, lo);
        let le_hi = vcleq_u8(v, hi);
        let is_ctrl = vandq_u8(ge_lo, le_hi);
        let bad = vorrq_u8(is_nul, is_ctrl);
        if vmaxvq_u8(bad) != 0 {
            return false;
        }
        i += 16;
    }
    bytes[i..].iter().all(|&b| is_field_value_inner(b))
}

/// Validate `h11` `field_value` using runtime-dispatched SIMD.
#[inline]
pub fn validate_field_value(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if !is_field_vchar(bytes[0]) || !is_field_vchar(bytes[bytes.len() - 1]) {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if bytes.len() >= 32 && is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime cpuid check confirmed AVX2 support.
            return unsafe { validate_field_value_inner_avx2(bytes) };
        }
        if bytes.len() >= 16 {
            // SAFETY: SSE2 is baseline on x86_64.
            return unsafe { validate_field_value_inner_sse2(bytes) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if bytes.len() >= 16 {
            // SAFETY: NEON is baseline on aarch64.
            return unsafe { validate_field_value_inner_neon(bytes) };
        }
    }
    bytes.iter().all(|&b| is_field_value_inner(b))
}

/// Scalar ASCII lowercase conversion into `out`.
#[inline]
pub fn ascii_lowercase_scalar(src: &[u8]) -> Vec<u8> {
    src.iter().map(|&b| b.to_ascii_lowercase()).collect()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
// SAFETY: Caller guarantees x86_64 target (SSE2 is baseline) and `dst.len() == src.len()`.
unsafe fn ascii_lowercase_sse2_into(src: &[u8], dst: &mut [u8]) {
    use std::arch::x86_64::*;
    let len = src.len();
    let s_ptr = src.as_ptr();
    let d_ptr = dst.as_mut_ptr();
    let mut i = 0;
    let a_minus_1 = _mm_set1_epi8((b'A' - 1) as i8);
    let z_plus_1 = _mm_set1_epi8((b'Z' + 1) as i8);
    let bit20 = _mm_set1_epi8(0x20i8);
    while i + 16 <= len {
        // SAFETY: i + 16 <= len guarantees 16 readable/writable bytes.
        let v = _mm_loadu_si128(s_ptr.add(i) as *const __m128i);
        let gt_a = _mm_cmpgt_epi8(v, a_minus_1);
        let lt_z = _mm_cmplt_epi8(v, z_plus_1);
        let is_upper = _mm_and_si128(gt_a, lt_z);
        let lowered = _mm_or_si128(v, _mm_and_si128(is_upper, bit20));
        _mm_storeu_si128(d_ptr.add(i) as *mut __m128i, lowered);
        i += 16;
    }
    while i < len {
        // SAFETY: i < len.
        *d_ptr.add(i) = (*s_ptr.add(i)).to_ascii_lowercase();
        i += 1;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
// SAFETY: Caller must verify `is_x86_feature_detected!("avx2")` and `dst.len() == src.len()`.
unsafe fn ascii_lowercase_avx2_into(src: &[u8], dst: &mut [u8]) {
    use std::arch::x86_64::*;
    let len = src.len();
    let s_ptr = src.as_ptr();
    let d_ptr = dst.as_mut_ptr();
    let mut i = 0;
    let a_minus_1 = _mm256_set1_epi8((b'A' - 1) as i8);
    let z_plus_1 = _mm256_set1_epi8((b'Z' + 1) as i8);
    let bit20 = _mm256_set1_epi8(0x20i8);
    while i + 32 <= len {
        // SAFETY: i + 32 <= len guarantees 32 readable/writable bytes.
        let v = _mm256_loadu_si256(s_ptr.add(i) as *const __m256i);
        let gt_a = _mm256_cmpgt_epi8(v, a_minus_1);
        let lt_z = _mm256_cmpgt_epi8(z_plus_1, v);
        let is_upper = _mm256_and_si256(gt_a, lt_z);
        let lowered = _mm256_or_si256(v, _mm256_and_si256(is_upper, bit20));
        _mm256_storeu_si256(d_ptr.add(i) as *mut __m256i, lowered);
        i += 32;
    }
    // SAFETY: SSE2 is baseline on x86_64.
    ascii_lowercase_sse2_into(&src[i..], &mut dst[i..]);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
// SAFETY: Caller guarantees aarch64 target and `dst.len() == src.len()`.
unsafe fn ascii_lowercase_neon_into(src: &[u8], dst: &mut [u8]) {
    use std::arch::aarch64::*;
    let len = src.len();
    let s_ptr = src.as_ptr();
    let d_ptr = dst.as_mut_ptr();
    let mut i = 0;
    let lo = vdupq_n_u8(b'A');
    let hi = vdupq_n_u8(b'Z');
    let bit20 = vdupq_n_u8(0x20);
    while i + 16 <= len {
        // SAFETY: i + 16 <= len guarantees 16 readable/writable bytes.
        let v = vld1q_u8(s_ptr.add(i));
        let ge_a = vcgeq_u8(v, lo);
        let le_z = vcleq_u8(v, hi);
        let is_upper = vandq_u8(ge_a, le_z);
        let lowered = vorrq_u8(v, vandq_u8(is_upper, bit20));
        vst1q_u8(d_ptr.add(i), lowered);
        i += 16;
    }
    while i < len {
        // SAFETY: i < len.
        *d_ptr.add(i) = (*s_ptr.add(i)).to_ascii_lowercase();
        i += 1;
    }
}

/// ASCII lowercase conversion using runtime-dispatched SIMD.
#[inline]
pub fn ascii_lowercase(src: &[u8]) -> Vec<u8> {
    let len = src.len();
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 32 && is_x86_feature_detected!("avx2") {
            let mut dst = vec![0u8; len];
            // SAFETY: Runtime cpuid check confirmed AVX2 support and dst.len() == src.len().
            unsafe { ascii_lowercase_avx2_into(src, &mut dst) };
            return dst;
        }
        if len >= 16 {
            let mut dst = vec![0u8; len];
            // SAFETY: SSE2 is baseline on x86_64 and dst.len() == src.len().
            unsafe { ascii_lowercase_sse2_into(src, &mut dst) };
            return dst;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let mut dst = vec![0u8; len];
            // SAFETY: NEON is baseline on aarch64 and dst.len() == src.len().
            unsafe { ascii_lowercase_neon_into(src, &mut dst) };
            return dst;
        }
    }
    ascii_lowercase_scalar(src)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_byte_and_crlf_all_alignments() {
        let mut backing = [b'x'; 200];
        for align in 0..32 {
            for len in 0..=128 {
                let slice = &mut backing[align..align + len];
                slice.fill(b'a');
                assert_eq!(find_byte(slice, b'\n'), find_byte_scalar(slice, b'\n'));
                assert_eq!(find_crlf(slice), find_crlf_scalar(slice));
                assert_eq!(find_blank_line(slice), find_blank_line_scalar(slice));

                for pos in 0..len {
                    slice[pos] = b'\n';
                    assert_eq!(
                        find_byte(slice, b'\n'),
                        find_byte_scalar(slice, b'\n'),
                        "align={align} len={len} pos={pos}"
                    );
                    slice[pos] = b'a';
                }

                if len >= 2 {
                    for pos in 0..len - 1 {
                        slice[pos] = b'\r';
                        slice[pos + 1] = b'\n';
                        assert_eq!(
                            find_crlf(slice),
                            find_crlf_scalar(slice),
                            "crlf align={align} len={len} pos={pos}"
                        );
                        slice[pos] = b'a';
                        slice[pos + 1] = b'a';
                    }
                    for pos in 0..len - 1 {
                        slice[pos] = b'\n';
                        slice[pos + 1] = b'\n';
                        assert_eq!(
                            find_blank_line(slice),
                            find_blank_line_scalar(slice),
                            "nn align={align} len={len} pos={pos}"
                        );
                        slice[pos] = b'a';
                        slice[pos + 1] = b'a';
                    }
                }
                if len >= 3 {
                    for pos in 0..len - 2 {
                        slice[pos] = b'\n';
                        slice[pos + 1] = b'\r';
                        slice[pos + 2] = b'\n';
                        assert_eq!(
                            find_blank_line(slice),
                            find_blank_line_scalar(slice),
                            "nrn align={align} len={len} pos={pos}"
                        );
                        slice[pos] = b'a';
                        slice[pos + 1] = b'a';
                        slice[pos + 2] = b'a';
                    }
                }
            }
        }
    }

    #[test]
    fn test_validate_vchar_and_field_value_all_alignments() {
        let mut backing = [b'A'; 200];
        let bad_bytes = [0x00u8, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x7F, 0x80, 0xFF];
        for align in 0..32 {
            for len in 0..=128 {
                let slice = &mut backing[align..align + len];
                slice.fill(b'A');
                assert_eq!(validate_vchar(slice), validate_vchar_scalar(slice));
                assert_eq!(
                    validate_field_value(slice),
                    validate_field_value_scalar(slice)
                );
                assert_eq!(ascii_lowercase(slice), ascii_lowercase_scalar(slice));

                for pos in 0..len {
                    for &bad in &bad_bytes {
                        slice[pos] = bad;
                        assert_eq!(
                            validate_vchar(slice),
                            validate_vchar_scalar(slice),
                            "vchar align={align} len={len} pos={pos} bad={bad:#x}"
                        );
                        assert_eq!(
                            validate_field_value(slice),
                            validate_field_value_scalar(slice),
                            "fv align={align} len={len} pos={pos} bad={bad:#x}"
                        );
                    }
                    slice[pos] = b'A';
                }
            }
        }
    }
}
