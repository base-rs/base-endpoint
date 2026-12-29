// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;

/// The product of two elements, a bit at a time (NIST SP 800-38D §6.3, algorithm 1).
fn multiply(x: u128, y: u128) -> u128 {
    let (mut product, mut power) = (0, y);
    for bit in (0..128).rev() {
        if (x >> bit) & 1 == 1 {
            product ^= power;
        }
        power = times_x(power);
    }
    product
}

/// GHASH of `data` as associated data alone, with that product.
fn reference(h: u128, data: &[u8]) -> u128 {
    let mut hash = 0;
    for chunk in data.chunks(16) {
        let mut block = [0; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        hash = multiply(hash ^ u128::from_be_bytes(block), h);
    }
    multiply(hash ^ ((data.len() as u128 * 8) << 64), h)
}

/// A deterministic xorshift64 source.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn element(&mut self) -> u128 {
        (u128::from(self.next()) << 64) | u128::from(self.next())
    }

    fn bytes(&mut self, size: usize) -> Vec<u8> {
        (0..size).map(|_| self.next() as u8).collect()
    }
}

/// Keys that exercise the reduction: zero, one (x⁰), x¹²⁷, every coefficient, then random ones.
fn keys(random: &mut Random) -> Vec<u128> {
    let mut keys = vec![0, 1 << 127, 1, u128::MAX];
    keys.extend((0..60).map(|_| random.element()));
    keys
}

/// Sizes around each block boundary of a few blocks, then random ones up to a full datagram.
fn sizes(random: &mut Random) -> Vec<usize> {
    let mut sizes: Vec<usize> = (0..=50).collect();
    sizes.extend((0..20).map(|_| (random.next() % 1_500) as usize));
    sizes
}

/// Checks `hash` against the reference for many keys and data.
fn matches_the_reference(hash: impl Fn(&Key, &[u8]) -> u128) {
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    for h in keys(&mut random) {
        let key = Key::new(h);
        for size in sizes(&mut random) {
            let data = random.bytes(size);
            assert_eq!(
                hash(&key, &data),
                reference(h, &data),
                "H {h:032x}, {size} bytes"
            );
        }
    }
}

#[test]
fn the_table_matches_the_bit_by_bit_reference() {
    matches_the_reference(|key, data| key.hash(data, None));
}

#[test]
fn the_carry_less_multiply_matches_the_bit_by_bit_reference() {
    let Some(fast) = Fast::detect() else {
        eprintln!("skipped: this CPU has no carry-less multiply");
        return;
    };
    matches_the_reference(|key, data| key.hash(data, Some(fast)));
}

#[test]
fn the_reduction_table_holds_each_byte_times_x8() {
    // x⁸ is the element whose bit 119 is set; a byte t is the coefficients of x¹²⁰ to x¹²⁷.
    let table = reduction();
    for byte in 0..256 {
        assert_eq!(table[byte], REDUCTION[byte]);
        assert_eq!(
            u128::from(REDUCTION[byte]) << 112,
            multiply(byte as u128, 1 << 119)
        );
    }
}
