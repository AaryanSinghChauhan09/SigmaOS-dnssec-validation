// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use dnssec_validation::{validate_name, validate_qtype};

#[test]
fn validate_dns_name_and_qtype() {
    // Arrange & Act & Assert
    assert!(validate_name("example.invalid").is_ok());
    assert!(validate_name("").is_err());
    assert_eq!(validate_qtype("a").unwrap(), "A");
    assert!(validate_qtype("BOGUS").is_err());
}
