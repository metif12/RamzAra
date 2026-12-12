module tls

import crypto.rand
import math.big

// Pure-V ECDSA sign/verify for P-256/P-384/P-521 (FIPS 186-5), following
// the dtls12 big-integer curve pattern. This replaces the stdlib
// `crypto.ecdsa` backend dependency (C-backed mbedTLS/OpenSSL in current
// V) on the TLS certificate/CertificateVerify paths so the `tls` package
// no longer imports `crypto.ecdsa`. ECDHE uses the faster limb
// implementations in secp256r1_pure.v / secp384r1_pure.v instead.

// EcCurve selects a NIST prime curve for pure ECDSA operations.
enum EcCurve {
	p256
	p384
	p521
}

fn ec_curve_for_point_len(len int) !EcCurve {
	return match len {
		65 { EcCurve.p256 }
		97 { EcCurve.p384 }
		133 { EcCurve.p521 }
		else { return error('tls: bad EC point length') }
	}
}

fn ec_curve_for_scalar_len(len int) !EcCurve {
	return match len {
		32 { EcCurve.p256 }
		48 { EcCurve.p384 }
		66 { EcCurve.p521 }
		else { return error('tls: bad EC scalar length') }
	}
}

fn (c EcCurve) scalar_size() int {
	return match c {
		.p256 { 32 }
		.p384 { 48 }
		.p521 { 66 }
	}
}

fn ec_curve_for_key_kind(kind ServerKeyKind) !EcCurve {
	return match kind {
		.ecdsa_p256 { EcCurve.p256 }
		.ecdsa_p384 { EcCurve.p384 }
		.ecdsa_p521 { EcCurve.p521 }
		else { return error('tls: not an ECDSA credential kind') }
	}
}

fn (c EcCurve) default_hash() RsaHash {
	return match c {
		.p256 { RsaHash.sha256 }
		.p384 { RsaHash.sha384 }
		.p521 { RsaHash.sha512 }
	}
}

fn (c EcCurve) scheme() u16 {
	return match c {
		.p256 { u16(0x0403) }
		.p384 { u16(0x0503) }
		.p521 { u16(0x0603) }
	}
}

// EcParams holds big-integer curve parameters.
struct EcParams {
	p  big.Integer
	n  big.Integer
	gx big.Integer
	gy big.Integer
	b  big.Integer
}

fn ec_params(c EcCurve) EcParams {
	match c {
		.p256 {
			return EcParams{
				p:  big.integer_from_radix('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff', 16) or { panic(err) }
				n:  big.integer_from_radix('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551', 16) or { panic(err) }
				gx: big.integer_from_radix('6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296', 16) or { panic(err) }
				gy: big.integer_from_radix('4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5', 16) or { panic(err) }
				b:  big.integer_from_radix('5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b', 16) or { panic(err) }
			}
		}
		.p384 {
			return EcParams{
				p:  big.integer_from_radix('fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff', 16) or { panic(err) }
				n:  big.integer_from_radix('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973', 16) or { panic(err) }
				gx: big.integer_from_radix('aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7', 16) or { panic(err) }
				gy: big.integer_from_radix('3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f', 16) or { panic(err) }
				b:  big.integer_from_radix('b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef', 16) or { panic(err) }
			}
		}
		.p521 {
			return EcParams{
				p:  big.integer_from_radix('1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 16) or { panic(err) }
				n:  big.integer_from_radix('1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409', 16) or { panic(err) }
				gx: big.integer_from_radix('c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66', 16) or { panic(err) }
				gy: big.integer_from_radix('11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650', 16) or { panic(err) }
				b:  big.integer_from_radix('51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00', 16) or { panic(err) }
			}
		}
	}
}

// EcPoint is an affine curve point; inf marks the point at infinity.
struct EcPoint {
	x   big.Integer
	y   big.Integer
	inf bool
}

fn ec_add(params EcParams, p1 EcPoint, p2 EcPoint) EcPoint {
	if p1.inf {
		return p2
	}
	if p2.inf {
		return p1
	}
	if p1.x == p2.x {
		if p1.y == p2.y {
			return ec_double(params, p1)
		}
		return EcPoint{
			inf: true
		}
	}
	num := (p2.y - p1.y).mod_euclid(params.p)
	den := (p2.x - p1.x).mod_euclid(params.p)
	lmb := (num * den.mod_inverse(params.p) or { panic(err) }) % params.p
	x3 := (((lmb * lmb) % params.p - p1.x).mod_euclid(params.p) - p2.x).mod_euclid(params.p)
	y3 := ((lmb * (p1.x - x3).mod_euclid(params.p)) % params.p - p1.y).mod_euclid(params.p)
	return EcPoint{
		x: x3
		y: y3
	}
}

fn ec_double(params EcParams, p1 EcPoint) EcPoint {
	if p1.inf {
		return p1
	}
	if p1.y.signum == 0 {
		return EcPoint{
			inf: true
		}
	}
	three := big.integer_from_int(3)
	two := big.integer_from_int(2)
	num := (((three * p1.x) % params.p * p1.x) % params.p - three).mod_euclid(params.p)
	den := (two * p1.y) % params.p
	lmb := (num * den.mod_inverse(params.p) or { panic(err) }) % params.p
	x3 := (((lmb * lmb) % params.p - p1.x).mod_euclid(params.p) - p1.x).mod_euclid(params.p)
	y3 := ((lmb * (p1.x - x3).mod_euclid(params.p)) % params.p - p1.y).mod_euclid(params.p)
	return EcPoint{
		x: x3
		y: y3
	}
}

fn ec_mul(params EcParams, k big.Integer, point EcPoint) EcPoint {
	mut acc := EcPoint{
		inf: true
	}
	bits := k.bit_len()
	for i := bits - 1; i >= 0; i-- {
		acc = ec_double(params, acc)
		if k.get_bit(u32(i)) {
			acc = ec_add(params, acc, point)
		}
	}
	return acc
}

fn ec_base_point(params EcParams) EcPoint {
	return EcPoint{
		x: params.gx
		y: params.gy
	}
}

fn ec_is_on_curve(params EcParams, x big.Integer, y big.Integer) bool {
	if x.signum < 0 || !(x < params.p) {
		return false
	}
	if y.signum < 0 || !(y < params.p) {
		return false
	}
	three := big.integer_from_int(3)
	lhs := (y * y) % params.p
	rhs := ((((x * x) % params.p * x) % params.p - (three * x) % params.p).mod_euclid(params.p) + params.b).mod_euclid(params.p)
	return lhs == rhs
}

fn ec_i2osp(x big.Integer, size int) ![]u8 {
	b, _ := x.bytes()
	if b.len > size {
		return error('tls: EC integer too large')
	}
	mut out := []u8{len: size}
	for i in 0 .. b.len {
		out[size - b.len + i] = b[i]
	}
	return out
}

fn ec_os2ip(b []u8) big.Integer {
	return big.integer_from_bytes(b)
}

fn ec_point_from_bytes(point []u8, curve EcCurve) !EcPoint {
	params := ec_params(curve)
	size := curve.scalar_size()
	if point.len != 2 * size + 1 {
		return error('tls: bad EC public point length')
	}
	if point[0] != 0x04 {
		return error('tls: EC public point must be uncompressed')
	}
	x := ec_os2ip(point[1..1 + size])
	y := ec_os2ip(point[1 + size..])
	if !ec_is_on_curve(params, x, y) {
		return error('tls: EC public point is not on the curve')
	}
	return EcPoint{
		x: x
		y: y
	}
}

fn ec_point_to_bytes(point EcPoint, curve EcCurve) ![]u8 {
	if point.inf {
		return error('tls: EC point at infinity has no encoding')
	}
	size := curve.scalar_size()
	mut out := []u8{cap: 2 * size + 1}
	out << u8(0x04)
	out << ec_i2osp(point.x, size)!
	out << ec_i2osp(point.y, size)!
	return out
}

// ec_public_from_scalar returns the uncompressed public point for a scalar
// in [1, n-1] on the given curve.
fn ec_public_from_scalar(scalar []u8, curve EcCurve) ![]u8 {
	params := ec_params(curve)
	if scalar.len != curve.scalar_size() {
		return error('tls: bad EC scalar length')
	}
	d := ec_os2ip(scalar)
	if d.signum == 0 || !(d < params.n) {
		return error('tls: EC scalar is zero or >= curve order')
	}
	return ec_point_to_bytes(ec_mul(params, d, ec_base_point(params)), curve)
}

fn ec_digest_int(digest []u8, curve EcCurve, n big.Integer) big.Integer {
	// FIPS 186-5: leftmost bits of the hash; all hash/curve combinations
	// here are byte-aligned except shorter hashes, which are used whole.
	e := if digest.len > curve.scalar_size() { digest[..curve.scalar_size()] } else { digest }
	return ec_os2ip(e) % n
}

fn ec_der_encode(tag u8, body []u8) []u8 {
	mut out := [tag]
	if body.len < 128 {
		out << u8(body.len)
	} else {
		mut lb := []u8{}
		mut n := body.len
		for n > 0 {
			lb.insert(0, u8(n & 0xff))
			n >>= 8
		}
		out << u8(0x80 | lb.len)
		out << lb
	}
	out << body
	return out
}

fn ec_int_to_der(x big.Integer) []u8 {
	b, _ := x.bytes()
	mut body := []u8{}
	if b.len == 0 || b[0] & 0x80 != 0 {
		body << u8(0)
	}
	body << b
	return ec_der_encode(0x02, body)
}

fn ec_sig_to_der(r big.Integer, s big.Integer) []u8 {
	mut inner := ec_int_to_der(r)
	inner << ec_int_to_der(s)
	return ec_der_encode(0x30, inner)
}

fn ec_sig_from_der(sig []u8, curve EcCurve) !(big.Integer, big.Integer) {
	params := ec_params(curve)
	tag, seq, consumed := der_tlv(sig) or { return err }
	if tag != 0x30 || consumed != sig.len {
		return error('tls: bad ECDSA signature encoding')
	}
	itag, r_bytes, r_consumed := der_tlv(seq) or { return err }
	if itag != 0x02 {
		return error('tls: bad ECDSA signature encoding')
	}
	stag, s_bytes, s_consumed := der_tlv(seq[r_consumed..]) or { return err }
	if stag != 0x02 || r_consumed + s_consumed != seq.len {
		return error('tls: bad ECDSA signature encoding')
	}
	for b in [r_bytes, s_bytes] {
		if b.len == 0 || b[0] & 0x80 != 0 {
			return error('tls: bad ECDSA signature integer')
		}
	}
	r := ec_os2ip(r_bytes)
	s := ec_os2ip(s_bytes)
	if r.signum == 0 || !(r < params.n) || s.signum == 0 || !(s < params.n) {
		return error('tls: ECDSA signature integers out of range')
	}
	return r, s
}

// ecdsa_pure_sign_digest signs a precomputed digest (the caller chooses
// and applies the hash exactly once) and returns the DER signature.
fn ecdsa_pure_sign_digest(scalar []u8, curve EcCurve, digest []u8) ![]u8 {
	if scalar.len != curve.scalar_size() {
		return error('tls: bad EC scalar length')
	}
	params := ec_params(curve)
	one := big.integer_from_int(1)
	d := ec_os2ip(scalar)
	if d.signum == 0 || !(d < params.n) {
		return error('tls: EC scalar is zero or >= curve order')
	}
	e := ec_digest_int(digest, curve, params.n)
	n_minus_1 := params.n - one
	for {
		k_raw := rand.bytes(curve.scalar_size())!
		k := (ec_os2ip(k_raw) % n_minus_1) + one
		r_point := ec_mul(params, k, ec_base_point(params))
		if r_point.inf {
			continue
		}
		r := r_point.x % params.n
		if r.signum == 0 {
			continue
		}
		kinv := k.mod_inverse(params.n) or { continue }
		s := (kinv * (e + r * d)) % params.n
		if s.signum == 0 {
			continue
		}
		return ec_sig_to_der(r, s)
	}
}

// ecdsa_pure_verify_digest verifies a DER ECDSA signature over a
// precomputed digest against an uncompressed public point.
fn ecdsa_pure_verify_digest(point []u8, curve EcCurve, digest []u8, sig []u8) bool {
	params := ec_params(curve)
	q := ec_point_from_bytes(point, curve) or { return false }
	r, s := ec_sig_from_der(sig, curve) or { return false }
	e := ec_digest_int(digest, curve, params.n)
	w := s.mod_inverse(params.n) or { return false }
	u1 := (e * w) % params.n
	u2 := (r * w) % params.n
	mut pt := EcPoint{
		inf: true
	}
	if u1.signum != 0 {
		pt = ec_add(params, pt, ec_mul(params, u1, ec_base_point(params)))
	}
	if u2.signum != 0 {
		pt = ec_add(params, pt, ec_mul(params, u2, q))
	}
	if pt.inf {
		return false
	}
	return pt.x % params.n == r
}

// ecdsa_pure_sign_with_hash hashes msg once with h and signs the digest.
fn ecdsa_pure_sign_with_hash(scalar []u8, curve EcCurve, h RsaHash, msg []u8) ![]u8 {
	return ecdsa_pure_sign_digest(scalar, curve, rsa_hash_bytes(h, msg))
}

// ecdsa_pure_verify_with_hash hashes msg once with h and verifies sig.
fn ecdsa_pure_verify_with_hash(point []u8, curve EcCurve, h RsaHash, msg []u8, sig []u8) bool {
	return ecdsa_pure_verify_digest(point, curve, rsa_hash_bytes(h, msg), sig)
}
