module tls

import encoding.hex

fn test_p384_pure_vectors() {
	// Scalars 2 and 3: public points and the ECDH X-coordinate (6G) were
	// cross-checked against Python cryptography (SECP384R1 ECDH).
	mut two := []u8{len: 48}
	two[47] = 2
	assert p384_public_from_scalar(two)!.hex() == '0408d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df618e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80'

	mut three := []u8{len: 48}
	three[47] = 3
	pub3 := p384_public_from_scalar(three)!
	assert pub3.hex() == '04077a41d4606ffa1464793c7e5fdc7d98cb9d3910202dcd06bea4f240d3566da6b408bbae5026580d02d7e5c70500c831c995f7ca0b0c42837d0bbe9602a9fc998520b41c85115aa5f7684c0edc111eacc24abd6be4b5d298b65f28600a2f1df1'

	// (n-1)*G == -G (FIPS 186-5 domain parameters).
	n_minus_1 := hex.decode('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972') or {
		panic(err)
	}
	assert p384_public_from_scalar(n_minus_1)!.hex() == '04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce2846f15f1a0'

	assert p384_shared_secret(two, pub3)!.hex() == '627be1acd064d2b2226fe0d26f2d15d3c33ebcbb7f0f5da51cbd41f26257383021317d7202ff30e50937f0854e35c5df'
	assert p384_shared_secret(three, p384_public_from_scalar(two)!)!.hex() == '627be1acd064d2b2226fe0d26f2d15d3c33ebcbb7f0f5da51cbd41f26257383021317d7202ff30e50937f0854e35c5df'

	// Zero scalar and off-curve peer points are rejected.
	if _ := p384_public_from_scalar([]u8{len: 48}) {
		assert false, 'zero P-384 scalar must be rejected'
	}
	mut off_curve := pub3.clone()
	off_curve[96] = 1
	off_curve[48] = 1
	if _ := p384_shared_secret(two, off_curve) {
		assert false, 'off-curve P-384 peer point must be rejected'
	}
}
