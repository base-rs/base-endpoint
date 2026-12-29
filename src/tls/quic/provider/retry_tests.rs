// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

// Retry tags need no crypto library, so these run with the `tls` feature alone too.

use super::{Fast, Version, retry_tag_with};

mod tags;

/// Both ways of computing Retry tags, the CPU's carry-less multiply where it has one and the table always, give the tags that aws-lc-rs and ring computed.
#[test]
fn retry_tags_match_those_of_aws_lc_rs_and_ring() {
    let fast = Fast::detect();
    if fast.is_none() {
        eprintln!("this CPU has no carry-less multiply: only the table is checked");
    }
    for (size, tag_1, tag_2) in tags::TAGS {
        let input = tags::input(size);
        for fast in [None, fast] {
            assert_eq!(
                retry_tag_with(Version::V1, &input, fast),
                tag_1.to_be_bytes(),
                "version 1, {size} bytes"
            );
            assert_eq!(
                retry_tag_with(Version::V2, &input, fast),
                tag_2.to_be_bytes(),
                "version 2, {size} bytes"
            );
        }
    }
}

/// The pseudo-packet of RFC 9001 Appendix A.4's Retry: the original destination connection ID, 8394c8f03e515708, and its size, then the packet less its tag.
const PSEUDO_PACKET_1: [u8; 29] = [
    0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08,
    0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
];

/// The same for RFC 9369 Appendix A.4's Retry, of QUIC version 2.
const PSEUDO_PACKET_2: [u8; 29] = [
    0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0xcf, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08,
    0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
];

/// Both ways give the RFCs' tags, with no crypto library built.
#[test]
fn retry_tags_match_the_rfcs() {
    for fast in [None, Fast::detect()] {
        assert_eq!(
            retry_tag_with(Version::V1, &PSEUDO_PACKET_1, fast),
            0x04a265ba2eff4d829058fb3f0f2496ba_u128.to_be_bytes()
        );
        assert_eq!(
            retry_tag_with(Version::V2, &PSEUDO_PACKET_2, fast),
            0xc8646ce8bfe33952d955543665dcc7b6_u128.to_be_bytes()
        );
    }
}
