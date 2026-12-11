module tls

import encoding.hex

fn test_p256_pure_vectors() {
	// Scalars 2 and 3: public points and the ECDH X-coordinate (6G) were
	// cross-checked against Python cryptography (SECP256R1 ECDH).
	mut two := []u8{len: 32}
	two[31] = 2
	assert p256_public_from_scalar(two)!.hex() == '047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1'

	mut three := []u8{len: 32}
	three[31] = 3
	pub3 := p256_public_from_scalar(three)!
	assert pub3.hex() == '045ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032'

	// (n-1)*G == -G (FIPS 186-5 domain parameters).
	n_minus_1 := hex.decode('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550') or {
		panic(err)
	}
	assert p256_public_from_scalar(n_minus_1)!.hex() == '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a'

	assert p256_shared_secret(two, pub3)!.hex() == 'b01a172a76a4602c92d3242cb897dde3024c740debb215b4c6b0aae93c2291a9'
	assert p256_shared_secret(three, p256_public_from_scalar(two)!)!.hex() == 'b01a172a76a4602c92d3242cb897dde3024c740debb215b4c6b0aae93c2291a9'

	// Zero and out-of-range scalars, and off-curve peer points, are rejected.
	if _ := p256_public_from_scalar([]u8{len: 32}) {
		assert false, 'zero P-256 scalar must be rejected'
	}
	mut off_curve := pub3.clone()
	off_curve[64] = 1
	off_curve[32] = 1
	if _ := p256_shared_secret(two, off_curve) {
		assert false, 'off-curve P-256 peer point must be rejected'
	}
}
