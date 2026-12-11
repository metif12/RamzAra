module tls

import crypto.pem
import os

fn test_extract_ecdsa_pubkey() {
	pem_text := os.read_file(@VMODROOT + '/tls/testdata/quiche_p256_handshake_server_cert.pem') or { panic(err) }
	block, _ := pem.decode(pem_text) or { panic('no pem') }
	pk := extract_ecdsa_pubkey(block.data) or { panic(err) }
	// Uncompressed P-256 point bytes: length 65 with 0x04 prefix.
	assert pk.len == 65
	assert pk[0] == 0x04
}
