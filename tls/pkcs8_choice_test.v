module tls

import x.crypto.mldsa

fn der_encode(tag u8, content []u8) []u8 {
	mut out := [tag]
	if content.len < 128 {
		out << u8(content.len)
	} else if content.len < 256 {
		out << u8(0x81)
		out << u8(content.len)
	} else {
		out << u8(0x82)
		out << u8(content.len >> 8)
		out << u8(content.len & 0xff)
	}
	out << content
	return out
}

// mldsa65_pkcs8 wraps an ML-DSA-65 privateKey OCTET STRING payload in a
// PKCS#8 PrivateKeyInfo.
fn mldsa65_pkcs8(inner []u8) []u8 {
	oid := [u8(0x06), 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]
	mut body := der_encode(0x02, [u8(0x00)])
	body << der_encode(0x30, oid)
	body << der_encode(0x04, inner)
	return der_encode(0x30, body)
}

// All three RFC 9881 / RFC 9935 CHOICE arms must parse back to the same key,
// and encodings outside the CHOICE must be rejected.
fn test_mldsa_pkcs8_choice_arms() {
	sk := mldsa.PrivateKey.generate(.ml_dsa_65) or { panic(err) }
	seed := sk.seed()
	expanded := sk.bytes()

	from_seed := parse_mldsa_private_key(mldsa65_pkcs8(der_encode(0x80, seed)),
		.ml_dsa_65) or { panic(err) }
	assert from_seed.equal(sk), 'seed [0] arm must regenerate the key'
	assert from_seed.public_key().equal(sk.public_key())

	from_expanded := parse_mldsa_private_key(mldsa65_pkcs8(der_encode(0x04, expanded)),
		.ml_dsa_65) or { panic(err) }
	// equal() is seed-based and meaningless for from_bytes keys; compare bytes.
	assert from_expanded.equal_bytes(sk), 'expandedKey arm must load the key'
	assert from_expanded.public_key().equal(sk.public_key())

	mut both := der_encode(0x04, seed)
	both << der_encode(0x04, expanded)
	from_both := parse_mldsa_private_key(mldsa65_pkcs8(der_encode(0x30, both)),
		.ml_dsa_65) or { panic(err) }
	assert from_both.equal(sk), 'both arm must regenerate from the seed'

	// Sign/verify roundtrip through the expanded-only key.
	msg := 'pkcs8 choice'.bytes()
	sig := from_expanded.sign(msg, mldsa.SignerOpts{}) or { panic(err) }
	assert from_expanded.public_key().verify(msg, sig, mldsa.SignerOpts{}) or { panic(err) }

	// Bare 32-byte seed (previous nonstandard acceptance) is now rejected.
	if _ := parse_mldsa_private_key(mldsa65_pkcs8(seed), .ml_dsa_65) {
		assert false, 'bare seed encoding must be rejected'
	}
	// Unsupported CHOICE tag.
	if _ := parse_mldsa_private_key(mldsa65_pkcs8(der_encode(0x81, seed)), .ml_dsa_65) {
		assert false, 'unsupported CHOICE tag must be rejected'
	}
	// Wrong seed length and wrong expanded length.
	if _ := parse_mldsa_private_key(mldsa65_pkcs8(der_encode(0x80, seed[..31])), .ml_dsa_65) {
		assert false, 'short seed must be rejected'
	}
	if _ := parse_mldsa_private_key(mldsa65_pkcs8(der_encode(0x04, expanded[..expanded.len - 1])),
		.ml_dsa_65) {
		assert false, 'short expanded key must be rejected'
	}
	// Trailing data after the privateKey OCTET STRING.
	mut trailing := mldsa65_pkcs8(der_encode(0x80, seed))
	trailing << u8(0x00)
	if _ := parse_mldsa_private_key(trailing, .ml_dsa_65) {
		assert false, 'trailing data must be rejected'
	}
	// Trailing element inside the both SEQUENCE.
	mut both_extra := der_encode(0x04, seed)
	both_extra << der_encode(0x04, expanded)
	both_extra << der_encode(0x04, [u8(1)])
	if _ := parse_mldsa_private_key(mldsa65_pkcs8(der_encode(0x30, both_extra)), .ml_dsa_65) {
		assert false, 'trailing element in both arm must be rejected'
	}
	// Empty privateKey payload.
	if _ := parse_mldsa_private_key(mldsa65_pkcs8([]u8{}), .ml_dsa_65) {
		assert false, 'empty privateKey must be rejected'
	}
}
