module mlkem

import crypto.sha256
import encoding.hex

// Regression pin: K-PKE key generation for this seed must produce the
// FIPS 203 ML-KEM-768 encapsulation key whose SHA-256 is below (vector
// cross-checked against OpenSSL 4.1.x via the vpqc KAT suite). This
// catches non-standard SampleNTT/NTT-domain multiplication regressions,
// which are self-consistent internally but fail cross-implementation.
fn test_kpke_keygen_kat_ek_hash() {
	d := hex.decode('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f') or {
		panic(err)
	}
	ek, _ := kpke_keygen(d) or { panic(err) }
	assert ek.len == 1184
	assert sha256.sum256(ek).hex() == '2b84ca051e50f7bc2608a028204c278df7bd8e395e6266985df5f22e3a64bd1a'
}

fn test_keygen_encaps_decaps() {
	ek, dk := keygen() or { panic(err) }
	ct, ss1 := encaps(ek) or { panic(err) }
	ss2 := decaps(dk, ct) or { panic(err) }
	assert ss1 == ss2
	assert ct.data.len == ct_size
	assert ek.data.len == ek_size
	assert dk.data.len == dk_size
}
