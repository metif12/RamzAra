module tls

import encoding.hex

struct EcVec {
	curve  EcCurve
	hash   RsaHash
	scalar string
	pubkey string
	sig    string
}

// Vectors: fixed scalars; public points derived with Python cryptography
// and signatures produced by OpenSSL 4.1.0 `dgst -sign` over
// "ramzara pure ecdsa test" (72616d7a61726120707572652065636473612074657374),
// including cross-combo hashes (P-256/SHA-512, P-384/SHA-256).
const ec_openssl_vectors = [
	EcVec{
		curve:  .p256
		hash:   .sha256
		scalar: '030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dd'
		pubkey: '043c8d9ab42bba702ed5b4b0baf36dd01312e1e297238624d5c995313b2050f5caa8f069634d9bd366a3fc6320daa9296b610a69bcd4d1876bccc08c0812e9b6ed'
		sig:    '3045022001d920ecc4e37a9192fdc996173e04e14079d2d72aa02169d7d5d10cfe1f9bf8022100c06ae5c1dd3748c77e5c89b07a3cdbb441ecfd31db97a93034fa8ef8e9ec28ea'
	},
	EcVec{
		curve:  .p384
		hash:   .sha384
		scalar: '030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454d'
		pubkey: '045c7eecf7276459303b8767ae82f7446649878795c0df0ec805c3bbbed6057c8e421113ff4eeaebb1fecd40470229f1f5bac32d494dc3bff1bf539217c34461a67f9131406263a8812f8b16cf0bfcb43e3445e2b35dd328dd432ddcb1d36451fe'
		sig:    '30660231009ad44b143a19a8d6ed79f93936fed91bcb09225bf99bd0aab37868306e61ef64854d8d652a4ec37181e69585339c7ec90231009e540f16de79cd46a4b4d8d3cabbabcacd6bc14bed99cd788e452b2e82776fb2751ce2012e39f8ccee8eeaf1ac0937d1'
	},
	EcVec{
		curve:  .p521
		hash:   .sha512
		scalar: '010a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3f0a07277824de484b6a96435f54e42ad8a25b2a5bdf3e843e3de30f09024845fc3'
		pubkey: '0401f419cf598e0957079e8368a45dea87e66614d9fd2bb469367103d9686d9d5a38f161b3ab4b3dc5dc6bb03fb929e52f12ab35265928754bb0144b0d509b87cc2c260171fad878abad0f660f4e866f66f4500ed7da585f2426321ddaf9f36bbaaa08faf8ef07f0e3577e3c90687047cabaf63fc7bef803d068758ba855fd7d1dfef4d3f4'
		sig:    '308188024200f0ac672df319a623fcf163d22945a9a30bedf008085024eba5a7d05076ea6fd3f39c07602738045aeaf61e55b8b3ce33bfcb323b94f33b7f8d7ad2b05b980ec6a0024201fa809ba5c79750a28b518e459e9c45a55925a3cd05312acd0ef688d12531f543535bc874f37028c6da2e7bf0fdd514365f75dcb5f351870d9beb13237f117a43a1'
	},
	EcVec{
		curve:  .p256
		hash:   .sha512
		scalar: '030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dd'
		pubkey: '043c8d9ab42bba702ed5b4b0baf36dd01312e1e297238624d5c995313b2050f5caa8f069634d9bd366a3fc6320daa9296b610a69bcd4d1876bccc08c0812e9b6ed'
		sig:    '304502205e7aa0d1611573c472b4dae438bff793069346c4aea9c4989520c861c37ed62c022100eab972c70b7c69f9ad55ab9f72f4e129b790d4aa62ae08af7983dab3bc65846f'
	},
	EcVec{
		curve:  .p384
		hash:   .sha256
		scalar: '030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454d'
		pubkey: '045c7eecf7276459303b8767ae82f7446649878795c0df0ec805c3bbbed6057c8e421113ff4eeaebb1fecd40470229f1f5bac32d494dc3bff1bf539217c34461a67f9131406263a8812f8b16cf0bfcb43e3445e2b35dd328dd432ddcb1d36451fe'
		sig:    '3065023100a8ca7fd2ead7efe4524db66dc5f7c6ffe81c7b9ac5badf1a836841fd03b67c40c5abfab5860126b6d997444e70cb0bd5023003fd6388879a60d8d4b2f4f145aaabec2f155622d52c28960b1184bdd89b6abb56291cf4ad92b75d83abcf9814e4872a'
	},
]

fn test_ecdsa_pure_openssl_vectors() {
	msg := 'ramzara pure ecdsa test'.bytes()
	for vec in ec_openssl_vectors {
		pubkey := hex.decode(vec.pubkey) or { panic(err) }
		sig := hex.decode(vec.sig) or { panic(err) }
		scalar := hex.decode(vec.scalar) or { panic(err) }
		assert ec_public_from_scalar(scalar, vec.curve)!.hex() == vec.pubkey, 'pubkey for ${vec.curve}'
		assert ecdsa_pure_verify_with_hash(pubkey, vec.curve, vec.hash, msg, sig), 'openssl sig must verify for ${vec.curve}/${vec.hash}'
		assert !ecdsa_pure_verify_with_hash(pubkey, vec.curve, vec.hash, 'tampered'.bytes(), sig), 'tampered msg must fail for ${vec.curve}/${vec.hash}'
		// Cross-curve/hash negatives: same sig under a different hash fails.
		other_hash := if vec.hash == .sha256 { RsaHash.sha512 } else { RsaHash.sha256 }
		assert !ecdsa_pure_verify_with_hash(pubkey, vec.curve, other_hash, msg, sig), 'wrong hash must fail for ${vec.curve}'
		// Pure signing roundtrip (random nonce) verifies, tampering fails.
		own_sig := ecdsa_pure_sign_with_hash(scalar, vec.curve, vec.hash, msg) or { panic(err) }
		assert ecdsa_pure_verify_with_hash(pubkey, vec.curve, vec.hash, msg, own_sig), 'pure sig must verify for ${vec.curve}/${vec.hash}'
		mut bad_sig := own_sig.clone()
		bad_sig[bad_sig.len - 1] ^= 0x01
		assert !ecdsa_pure_verify_with_hash(pubkey, vec.curve, vec.hash, msg, bad_sig), 'tampered pure sig must fail for ${vec.curve}'
	}
}

fn test_ecdsa_pure_rejects_bad_inputs() {
	msg := 'ramzara pure ecdsa test'.bytes()
	scalar := hex.decode(ec_openssl_vectors[0].scalar) or { panic(err) }
	pubkey := hex.decode(ec_openssl_vectors[0].pubkey) or { panic(err) }
	sig := hex.decode(ec_openssl_vectors[0].sig) or { panic(err) }
	// Truncated and trailing-garbage signatures fail.
	assert !ecdsa_pure_verify_with_hash(pubkey, .p256, .sha256, msg, sig[..sig.len - 1])
	mut long_sig := sig.clone()
	long_sig << u8(0)
	assert !ecdsa_pure_verify_with_hash(pubkey, .p256, .sha256, msg, long_sig)
	// Off-curve public point fails; zero scalar signing fails.
	mut bad_pub := pubkey.clone()
	bad_pub[pubkey.len - 1] ^= 0x01
	assert !ecdsa_pure_verify_with_hash(bad_pub, .p256, .sha256, msg, sig)
	if _ := ecdsa_pure_sign_with_hash([]u8{len: 32}, .p256, .sha256, msg) {
		assert false, 'zero scalar must be rejected'
	}
	if _ := ecdsa_pure_sign_with_hash(scalar, .p384, .sha384, msg) {
		assert false, 'wrong-size scalar must be rejected'
	}
}
