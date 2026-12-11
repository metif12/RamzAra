module tls

// SecP256r1MLKEM768 (0x11eb) struct-level exchange: client offers only the
// hybrid group, server selects it, and both sides derive identical
// handshake secrets from ECDHE(P-256) || ML-KEM-768.
fn test_secp256r1_hybrid_offer_select_and_keys_agree() {
	mut chs := new_client_handshake('localhost', []string{}, .hybrid_prefer, []CipherSuite{}) or {
		panic(err)
	}
	chs.offer_groups = [named_group_secp256r1_mlkem768]
	ch_msg := chs.build_client_hello() or { panic(err) }
	mut srv := new_server_handshake(.hybrid_prefer) or { panic(err) }
	flight := srv.process_client_hello(ch_msg) or { panic(err) }
	assert !is_hrr_flight(flight)
	assert srv.selected_group == named_group_secp256r1_mlkem768
	// The server flight carries SH + EE/Cert/CertVerify/Finished; the
	// client ingests the ServerHello message on its own.
	sh_msg, sh_len := parse_handshake_message(flight) or { panic(err) }
	_ = sh_msg
	chs.process_server_hello(flight[..sh_len]) or { panic(err) }
	assert chs.selected_group == named_group_secp256r1_mlkem768
	assert chs.handshake_keys.client_secret == srv.handshake_keys.client_secret
	assert chs.handshake_keys.server_secret == srv.handshake_keys.server_secret
}
