// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

// GHASH ([NIST SP 800-38D §6.4](https://doi.org/10.6028/NIST.SP.800-38D)) of associated data alone, under a hash key known when this crate is compiled: what AES-GCM's tag of an empty plaintext needs besides the key's encryption of the first counter block. QUIC's Retry Integrity Tags are such tags, under keys that RFC 9001 and RFC 9369 publish, so they need no AES and no crypto library.
//
// A field element is a `u128` read big-endian from its 16 bytes, so the coefficient of x⁰ is the top bit, and multiplying by x shifts right, reducing by x¹²⁸ = x⁷ + x² + x + 1, which is 0xE1 in the top byte. With a carry-less multiply instruction (PCLMULQDQ on x86-64, PMULL on aarch64) a block costs four multiplies and a reduction. Without one, Shoup's method uses a table of the key's products with every byte, built at compile time.

// The crate denies `unsafe` code, and `Fast::hash` is its one exemption, so the functions with target features below hold no `unsafe` of their own; these lints also refuse an `unsafe` block made redundant, and any `unsafe fn` whose body would rely on being unsafe.
#![deny(unsafe_op_in_unsafe_fn, unused_unsafe)]

/// A hash key H, with its table for CPUs without a carry-less multiply.
pub(super) struct Key {
    h: u128,
    /// `table[b]` is b·H, for the byte b as the coefficients of x⁰ (its top bit) to x⁷.
    table: [u128; 256],
}

/// `REDUCTION[t]` is the top 16 bits of t·x⁸, for the byte t as the coefficients of x¹²⁰ to x¹²⁷: what shifting them out by eight leaves behind. Its low 112 bits are zero.
static REDUCTION: [u16; 256] = reduction();

/// An element times x.
const fn times_x(value: u128) -> u128 {
    (value >> 1) ^ if value & 1 == 1 { 0xE1 << 120 } else { 0 }
}

const fn reduction() -> [u16; 256] {
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < 256 {
        let mut value = byte as u128;
        let mut step = 0;
        while step < 8 {
            value = times_x(value);
            step += 1;
        }
        table[byte] = (value >> 112) as u16;
        byte += 1;
    }
    table
}

impl Key {
    /// The key whose H is `h`, as the big-endian value of its 16 bytes.
    pub(super) const fn new(h: u128) -> Self {
        // H·xᵏ for k from 0 to 7; a byte's product is the sum of those its bits select.
        let mut powers = [0; 8];
        let mut power = h;
        let mut k = 0;
        while k < 8 {
            powers[k] = power;
            power = times_x(power);
            k += 1;
        }
        let mut table = [0; 256];
        let mut byte = 0;
        while byte < 256 {
            let mut product = 0;
            let mut k = 0;
            while k < 8 {
                if (byte >> (7 - k)) & 1 == 1 {
                    product ^= powers[k];
                }
                k += 1;
            }
            table[byte] = product;
            byte += 1;
        }
        Self { h, table }
    }

    /// GHASH of `data` as associated data with no ciphertext: its blocks, the last padded with zeros, then its length in bits and a zero ciphertext length. `data` is shorter than 2⁶¹ bytes, as anything in memory is, so its length in bits fits. With `fast`, the CPU's carry-less multiply computes it, and otherwise the table does; the results are the same.
    pub(super) fn hash(&self, data: &[u8], fast: Option<Fast>) -> u128 {
        match fast {
            Some(fast) => fast.hash(self.h, data),
            None => {
                let mut hash = 0;
                let (chunks, rest) = data.as_chunks::<16>();
                for chunk in chunks {
                    hash = self.times_h(hash ^ block(chunk));
                }
                if let Some(last) = last_block(rest) {
                    hash = self.times_h(hash ^ last);
                }
                self.times_h(hash ^ length_block(data))
            }
        }
    }

    // SECURITY: The table lookups are indexed by the data and the running hash, so their timing can depend on both, unlike the carry-less paths. That reveals nothing secret: H is public, and the data is a Retry pseudo-packet, which a server builds from the client's Initial and a client from what it sent and received, all in the clear on the network.
    /// `element`·H, by Horner's rule over its bytes from x¹²⁰–x¹²⁷ down to x⁰–x⁷.
    fn times_h(&self, element: u128) -> u128 {
        let bytes = element.to_le_bytes();
        let mut product = self.table[usize::from(bytes[0])];
        for &byte in &bytes[1..] {
            product = (product >> 8)
                ^ (u128::from(REDUCTION[(product & 0xff) as usize]) << 112)
                ^ self.table[usize::from(byte)];
        }
        product
    }
}

/// A whole block of the data. The loops over blocks are written out rather than shared through an iterator, whose state checks on each block cost a fifth of the carry-less path.
fn block(chunk: &[u8; 16]) -> u128 {
    u128::from_be_bytes(*chunk)
}

/// The data's last block, padded with zeros, if it ends part way through one.
fn last_block(rest: &[u8]) -> Option<u128> {
    (!rest.is_empty()).then(|| {
        let mut block = [0; 16];
        block[..rest.len()].copy_from_slice(rest);
        u128::from_be_bytes(block)
    })
}

/// The block that ends the hash: the data's length in bits, then the empty ciphertext's.
fn length_block(data: &[u8]) -> u128 {
    (data.len() as u128 * 8) << 64
}

/// The product of two elements from their 256-bit carry-less product, `high` and `low`, of their values as integers. In that product the coefficient of x⁰ is bit 254, so it is shifted up one bit before the top half's reduction (Gueron and Kounavis, Intel's carry-less multiplication white paper, algorithms 4 and 5). x86-64 does the same in vector registers.
#[cfg(target_arch = "aarch64")]
#[inline]
fn reduce(high: u128, low: u128) -> u128 {
    let high = (high << 1) | (low >> 127);
    let low = low << 1;
    let (mut x3, mut x2) = ((high >> 64) as u64, high as u64);
    let (mut x1, x0) = ((low >> 64) as u64, low as u64);
    x2 ^= x0 ^ (x0 >> 1) ^ (x0 >> 2) ^ (x0 >> 7);
    x1 ^= (x0 << 63) ^ (x0 << 62) ^ (x0 << 57);
    x3 ^= x1 ^ (x1 >> 1) ^ (x1 >> 2) ^ (x1 >> 7);
    x2 ^= (x1 << 63) ^ (x1 << 62) ^ (x1 << 57);
    (u128::from(x3) << 64) | u128::from(x2)
}

/// Proof that this CPU has a carry-less multiply: only [`detect`](Self::detect) makes one.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Clone, Copy)]
pub(super) struct Fast(());

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl Fast {
    /// A proof, if the CPU multiplies carry-less. The standard library caches what it detects, so asking again costs a load.
    pub(super) fn detect() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        let found = std::arch::is_x86_feature_detected!("pclmulqdq");
        #[cfg(target_arch = "aarch64")]
        let found = std::arch::is_aarch64_feature_detected!("aes");
        found.then_some(Self(()))
    }

    #[expect(
        unsafe_code,
        reason = "the crate's one exemption: a call to a function with target features, after detecting them"
    )]
    fn hash(self, h: u128, data: &[u8]) -> u128 {
        // SAFETY: `clmul::hash` enables only what `detect` found before making `self`: PCLMULQDQ on x86-64, and on aarch64 the AES extension, which the standard library detects only alongside Advanced SIMD, since its `aes` target feature implies `neon`. So calling it runs no instruction the CPU lacks.
        unsafe { clmul::hash(h, data) }
    }
}

/// No proof can exist where this module has no carry-less multiply.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[derive(Clone, Copy)]
pub(super) enum Fast {}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
impl Fast {
    /// None: the table computes every hash.
    pub(super) fn detect() -> Option<Self> {
        None
    }

    fn hash(self, _: u128, _: &[u8]) -> u128 {
        match self {}
    }
}

#[cfg(target_arch = "x86_64")]
mod clmul {
    use super::{block, last_block, length_block};
    use std::arch::x86_64::{
        __m128i, _mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_or_si128, _mm_set_epi64x,
        _mm_setzero_si128, _mm_slli_epi32, _mm_slli_si128, _mm_srli_epi32, _mm_srli_si128,
        _mm_unpackhi_epi64, _mm_xor_si128,
    };

    #[target_feature(enable = "pclmulqdq")]
    pub(super) fn hash(h: u128, data: &[u8]) -> u128 {
        let h = vector(h);
        let mut hash = _mm_setzero_si128();
        let (chunks, rest) = data.as_chunks::<16>();
        for chunk in chunks {
            hash = multiply(_mm_xor_si128(hash, vector(block(chunk))), h);
        }
        if let Some(last) = last_block(rest) {
            hash = multiply(_mm_xor_si128(hash, vector(last)), h);
        }
        value(multiply(_mm_xor_si128(hash, vector(length_block(data))), h))
    }

    /// The product of two elements, kept in vector registers (Gueron and Kounavis, Intel's carry-less multiplication white paper, algorithms 2 and 4): four multiplies, the 256-bit product shifted up one bit, since its coefficient of x⁰ is bit 254, then its top half reduced.
    #[target_feature(enable = "pclmulqdq")]
    fn multiply(a: __m128i, b: __m128i) -> __m128i {
        let low = _mm_clmulepi64_si128(a, b, 0x00);
        let high = _mm_clmulepi64_si128(a, b, 0x11);
        let middle = _mm_xor_si128(
            _mm_clmulepi64_si128(a, b, 0x10),
            _mm_clmulepi64_si128(a, b, 0x01),
        );
        let low = _mm_xor_si128(low, _mm_slli_si128(middle, 8));
        let high = _mm_xor_si128(high, _mm_srli_si128(middle, 8));
        // Shift the 256 bits up one, carrying between the 32-bit lanes and across the halves.
        let low_carries = _mm_srli_epi32(low, 31);
        let high_carries = _mm_srli_epi32(high, 31);
        let low = _mm_slli_epi32(low, 1);
        let high = _mm_slli_epi32(high, 1);
        let across = _mm_srli_si128(low_carries, 12);
        let low = _mm_or_si128(low, _mm_slli_si128(low_carries, 4));
        let high = _mm_or_si128(_mm_or_si128(high, _mm_slli_si128(high_carries, 4)), across);
        // Reduce by x¹²⁸ = x⁷ + x² + x + 1, in the reflected order.
        let first = _mm_xor_si128(
            _mm_xor_si128(_mm_slli_epi32(low, 31), _mm_slli_epi32(low, 30)),
            _mm_slli_epi32(low, 25),
        );
        let carried = _mm_srli_si128(first, 4);
        let low = _mm_xor_si128(low, _mm_slli_si128(first, 12));
        let second = _mm_xor_si128(
            _mm_xor_si128(_mm_srli_epi32(low, 1), _mm_srli_epi32(low, 2)),
            _mm_xor_si128(_mm_srli_epi32(low, 7), carried),
        );
        _mm_xor_si128(high, _mm_xor_si128(low, second))
    }

    #[target_feature(enable = "pclmulqdq")]
    fn vector(value: u128) -> __m128i {
        _mm_set_epi64x((value >> 64) as i64, value as i64)
    }

    #[target_feature(enable = "pclmulqdq")]
    fn value(vector: __m128i) -> u128 {
        let low = _mm_cvtsi128_si64(vector) as u64;
        let high = _mm_cvtsi128_si64(_mm_unpackhi_epi64(vector, vector)) as u64;
        (u128::from(high) << 64) | u128::from(low)
    }
}

#[cfg(target_arch = "aarch64")]
mod clmul {
    use super::{block, last_block, length_block, reduce};
    use std::arch::aarch64::vmull_p64;

    #[target_feature(enable = "neon,aes")]
    pub(super) fn hash(h: u128, data: &[u8]) -> u128 {
        let mut hash = 0;
        let (chunks, rest) = data.as_chunks::<16>();
        for chunk in chunks {
            hash = multiply(hash ^ block(chunk), h);
        }
        if let Some(last) = last_block(rest) {
            hash = multiply(hash ^ last, h);
        }
        multiply(hash ^ length_block(data), h)
    }

    #[target_feature(enable = "neon,aes")]
    fn multiply(a: u128, b: u128) -> u128 {
        let (a1, a0) = ((a >> 64) as u64, a as u64);
        let (b1, b0) = ((b >> 64) as u64, b as u64);
        let middle = vmull_p64(a0, b1) ^ vmull_p64(a1, b0);
        reduce(
            vmull_p64(a1, b1) ^ (middle >> 64),
            vmull_p64(a0, b0) ^ (middle << 64),
        )
    }
}

#[cfg(test)]
mod tests;
