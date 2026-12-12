module x509

// test_der_oid_checked_decoding locks the checked base-128 decoding shared
// with oid_string: oversized subidentifiers must error instead of silently
// overflowing a 32-bit accumulator, and the i32 boundary must still decode.
fn test_der_oid_checked_decoding() {
	// Normal ML-DSA-65 OID 2.16.840.1.101.3.4.3.18.
	s, n := der_oid([u8(0x06), 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]) or {
		panic(err)
	}
	assert s == '2.16.840.1.101.3.4.3.18'
	assert n == 11

	// Large but representable arcs decode exactly (u64 accumulator).
	s35, _ := der_oid([u8(0x06), 0x07, 0x60, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00]) or { panic(err) }
	assert s35 == '2.16.34359738368' // 2^35
	s31, _ := der_oid([u8(0x06), 0x06, 0x60, 0x88, 0x80, 0x80, 0x80, 0x00]) or { panic(err) }
	assert s31 == '2.16.2147483648' // 2^31, just past i32 max
	// Beyond u64 the decoder must error instead of wrapping
	// (0x81 followed by ten continuation bytes reaches 128^10 = 2^70).
	if _, _ := der_oid([u8(0x06), 0x0d, 0x60, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
		0x80, 0x80, 0x00]) {
		assert false, 'der_oid must reject subidentifier beyond u64'
	}
	// Boundary: 0x60 0x87 0xff 0xff 0xff 0x7f = 0x7fffffff must decode.
	max_s, _ := der_oid([u8(0x06), 0x06, 0x60, 0x87, 0xff, 0xff, 0xff, 0x7f]) or { panic(err) }
	assert max_s == '2.16.2147483647'

	// Non-minimal arc (leading 0x80) and truncated subidentifier.
	if _, _ := der_oid([u8(0x06), 0x03, 0x60, 0x80, 0x01]) {
		assert false, 'der_oid must reject non-minimal OID arc'
	}
	if _, _ := der_oid([u8(0x06), 0x02, 0x60, 0x81]) {
		assert false, 'der_oid must reject truncated OID subidentifier'
	}
}
