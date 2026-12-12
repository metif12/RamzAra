module tls

import os
import time

fn secp256_openssl_bin() string {
	res := os.exec(['openssl', 'version'])
	if res.exit_code == 0 {
		return 'openssl'
	}
	win := 'C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe'
	res2 := os.exec([win, 'version'])
	if res2.exit_code == 0 {
		return win
	}
	return ''
}

fn secp256_testdata(name string) string {
	return os.join_path(@VMODROOT, 'tls/testdata/' + name)
}

// Live interoperability helper: OpenSSL s_client restricted to one hybrid
// group against a RamzAra server. The client offers no other key share, so
// a completed handshake (both Finished messages verify) proves the server
// selected that group and derived identical shared secrets with OpenSSL.
fn openssl_group_interop(group string) string {
	bin := secp256_openssl_bin()
	if bin.len == 0 {
		return 'skip'
	}
	mut l := listen(Config{
		verify:  false
		cert:    secp256_testdata('p384_leaf_cert.pem')
		key:     secp256_testdata('p384_leaf_key.pem')
		pq_mode: .hybrid_prefer
	}) or { panic(err) }
	addr := l.addr() or { panic(err) }
	port := addr.port() or { panic(err) }
	ch := chan string{cap: 1}
	spawn fn (mut l Listener, ch chan string) {
		// Listener.accept() performs the handshake internally.
		mut conn := l.accept() or {
			ch <- 'hs err: ${err}'
			return
		}
		defer {
			conn.close() or {}
		}
		ch <- 'ok'
	}(mut l, ch)

	// Give the accept thread a moment to enter accept().
	time.sleep(200 * time.millisecond)
	res := os.exec([bin, 's_client', '-connect', '127.0.0.1:${port}', '-groups', group, '-brief'])
	_ = res
	result := <-ch
	l.close() or {}
	return '${result}; openssl: ${res.output[..if res.output.len > 300 {
		300
	} else {
		res.output.len
	}]}'
}

// SecP256r1MLKEM768 (0x11eb): ECDHE(P-256) || ML-KEM-768 shares and secret.
fn test_secp256r1mlkem768_openssl_interop() {
	out := openssl_group_interop('SecP256r1MLKEM768')
	if out == 'skip' {
		return
	}
	assert out.starts_with('ok'), 'openssl SecP256r1MLKEM768 handshake must complete, got: ${out}'
}

// X25519MLKEM768 (0x11ec): ML-KEM-first shares and secret per
// draft-kwiatkowski-tls-ecdhe-mlkem §3 (historical order for this group).
fn test_x25519mlkem768_openssl_interop() {
	out := openssl_group_interop('X25519MLKEM768')
	if out == 'skip' {
		return
	}
	assert out.starts_with('ok'), 'openssl X25519MLKEM768 handshake must complete, got: ${out}'
}
