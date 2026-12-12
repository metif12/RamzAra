module tls

import crypto.rand

// Pure-V secp384r1 (P-384) field arithmetic and ECDH scalar multiplication.
//
// Radix-2^32 limbs modulo p = 2^384 - 2^128 - 2^96 + 2^32 - 1, reduced by
// folding limbs at or above 2^384 via 2^384 == 2^128 + 2^96 - 2^32 + 1
// (mod p) with signed limb coefficients. Scalar multiplication uses
// Jacobian coordinates with a double-and-add-always ladder over all 384
// scalar bits; the add step's exceptional cases (R = infinity, R = P,
// R = -P) are corrected with branchless mask selects, so the operation
// sequence does not depend on secret scalar bits. This replaces the
// previous stdlib `crypto.ecdsa` backend dependency (C-backed in current
// V) so the SecP256r1MLKEM768 profile is pure-V like the rest of vpqc.
// Internal to the `tls` package; ported from vpqc hybrid/secp256r1.v (MIT)
// for the SecP256r1MLKEM768 group and classical P-384 ECDHE.

const fe384_prime_limbs = [u32(0xffffffff), 0x00000000, 0x00000000, 0xffffffff, 0xfffffffe, 0xffffffff,
	0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff]

const fe384_order_limbs = [u32(0xccc52973), 0xecec196a, 0x48b0a77a, 0x581a0db2, 0xf4372ddf, 0xc7634d81,
	0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff]

const fe384_curve_b_limbs = [u32(0xd3ec2aef), 0x2a85c8ed, 0x8a2ed19d, 0xc656398d, 0x5013875a,
	0x0314088f, 0xfe814112, 0x181d9c6e, 0xe3f82d19, 0x988e056b, 0xe23ee7e4, 0xb3312fa7]

struct Fe384 {
mut:
	d [12]u32
}

fn fe384_zero() Fe384 {
	return Fe384{}
}

fn fe384_one() Fe384 {
	mut r := Fe384{}
	r.d[0] = 1
	return r
}

fn fe384_from_limbs(l []u32) Fe384 {
	mut r := Fe384{}
	for i in 0 .. 12 {
		r.d[i] = l[i]
	}
	return r
}

// fe384_reduce folds a wide signed-limb value (base 2^32, 24 limbs) modulo
// p with a fixed, unconditional number of folding passes (keeping the
// operation sequence independent of secret-derived limb values), normalizes
// carries, and applies a branchless conditional subtraction.
fn fe384_reduce(mut x [24]i64) Fe384 {
	for i := 23; i >= 12; i-- {
		v := x[i]
		x[i] = 0
		x[i - 8] += v
		x[i - 9] += v
		x[i - 11] -= v
		x[i - 12] += v
	}
	for _ in 0 .. 6 {
		for i in 0 .. 12 {
			carry := x[i] >> 32
			x[i] &= 0xffffffff
			x[i + 1] += carry
		}
		v := x[12]
		x[12] = 0
		x[4] += v
		x[3] += v
		x[1] -= v
		x[0] += v
	}
	mut r := Fe384{}
	for i in 0 .. 12 {
		r.d[i] = u32(x[i] & 0xffffffff)
	}
	// Branchless conditional subtraction of p (subtract iff r >= p).
	mut borrow := u64(0)
	for i in 0 .. 12 {
		diff := u64(r.d[i]) - u64(fe384_prime_limbs[i]) - borrow
		borrow = (diff >> 63) & 1
	}
	mask := u64(0) - (u64(1) - borrow)
	mut b2 := u64(0)
	for i in 0 .. 12 {
		sub := u64(fe384_prime_limbs[i]) & mask
		diff := u64(r.d[i]) - sub - b2
		b2 = (diff >> 63) & 1
		r.d[i] = u32(diff & 0xffffffff)
	}
	return r
}

fn fe384_add(a Fe384, b Fe384) Fe384 {
	mut wide := [24]i64{}
	for i in 0 .. 12 {
		wide[i] = i64(a.d[i]) + i64(b.d[i])
	}
	return fe384_reduce(mut wide)
}

fn fe384_sub(a Fe384, b Fe384) Fe384 {
	mut wide := [24]i64{}
	mut carry := i64(0)
	for i in 0 .. 12 {
		acc := i64(a.d[i]) - i64(b.d[i]) + carry
		wide[i] = acc & 0xffffffff
		carry = acc >> 32
	}
	wide[12] = carry
	return fe384_reduce(mut wide)
}

fn fe384_mul(a Fe384, b Fe384) Fe384 {
	mut prod := [24]u64{}
	for i in 0 .. 12 {
		mut carry := u128(0)
		for j in 0 .. 12 {
			acc := u128(prod[i + j]) + u128(a.d[i]) * u128(b.d[j]) + carry
			prod[i + j] = u64(acc & 0xffffffff)
			carry = acc >> 32
		}
		prod[i + 12] = u64(carry)
	}
	mut wide := [24]i64{}
	for i in 0 .. 24 {
		wide[i] = i64(prod[i])
	}
	return fe384_reduce(mut wide)
}

fn fe384_mul_small(a Fe384, m u32) Fe384 {
	mut wide := [24]i64{}
	mut carry := i64(0)
	for i in 0 .. 12 {
		acc := i64(a.d[i]) * i64(m) + carry
		wide[i] = acc & 0xffffffff
		carry = acc >> 32
	}
	wide[12] = carry
	return fe384_reduce(mut wide)
}

fn fe384_neg(a Fe384) Fe384 {
	return fe384_sub(fe384_zero(), a)
}

// fe384_is_zero returns 1 iff a == 0, computed branchlessly.
fn fe384_is_zero(a Fe384) u32 {
	mut t := u64(0)
	for i in 0 .. 12 {
		t |= u64(a.d[i])
	}
	t |= t >> 16
	t |= t >> 8
	t |= t >> 4
	t |= t >> 2
	t |= t >> 1
	return u32(1) - u32(t & 1)
}

// fe384_inv computes a^(p-2); the multiply is mask-selected by the public
// exponent bits. inv(0) = 0 (only reachable for invalid inputs guarded by
// callers).
fn fe384_inv(a Fe384) Fe384 {
	pm2 := [u32(0xfffffffd), 0x00000000, 0x00000000, 0xffffffff, 0xfffffffe, 0xffffffff, 0xffffffff,
		0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff]
	mut result := fe384_one()
	for t := 383; t >= 0; t-- {
		result = fe384_mul(result, result)
		bit := (pm2[t / 32] >> (t % 32)) & 1
		product := fe384_mul(result, a)
		mask := u32(0) - bit
		for i in 0 .. 12 {
			result.d[i] = (product.d[i] & mask) | (result.d[i] & ~mask)
		}
	}
	return result
}

fn fe384_from_be(bytes []u8) Fe384 {
	mut r := Fe384{}
	for i in 0 .. 12 {
		byte_idx := 47 - (4 * i)
		r.d[i] = (u32(bytes[byte_idx - 3]) << 24) | (u32(bytes[byte_idx - 2]) << 16) | (u32(bytes[byte_idx - 1]) << 8) | u32(bytes[byte_idx])
	}
	return r
}

fn fe384_to_be(a Fe384) []u8 {
	mut out := []u8{len: 48}
	for i in 0 .. 12 {
		byte_idx := 47 - (4 * i)
		v := a.d[i]
		out[byte_idx - 3] = u8(v >> 24)
		out[byte_idx - 2] = u8((v >> 16) & 0xff)
		out[byte_idx - 1] = u8((v >> 8) & 0xff)
		out[byte_idx] = u8(v & 0xff)
	}
	return out
}

// fe384_limbs_lt returns 1 iff little-endian limbs a < b (borrow chain).
fn fe384_limbs_lt(a []u32, b []u32) u32 {
	mut borrow := u64(0)
	for i in 0 .. 12 {
		diff := u64(a[i]) - u64(b[i]) - borrow
		borrow = (diff >> 63) & 1
	}
	return u32(borrow)
}

struct Jac384 {
mut:
	x Fe384
	y Fe384
	z Fe384
}

fn jac384_infinity() Jac384 {
	mut r := Jac384{
		x: fe384_zero()
		y: fe384_one()
		z: fe384_zero()
	}
	return r
}

fn jac384_double(p Jac384) Jac384 {
	delta := fe384_mul(p.z, p.z)
	gamma := fe384_mul(p.y, p.y)
	beta := fe384_mul(p.x, gamma)
	alpha := fe384_mul_small(fe384_mul(fe384_sub(p.x, delta), fe384_add(p.x, delta)), 3)
	x3 := fe384_sub(fe384_mul(alpha, alpha), fe384_mul_small(beta, 8))
	yz := fe384_add(p.y, p.z)
	z3 := fe384_sub(fe384_sub(fe384_mul(yz, yz), gamma), delta)
	y3 := fe384_sub(fe384_mul(alpha, fe384_sub(fe384_mul_small(beta, 4), x3)),
		fe384_mul_small(fe384_mul(gamma, gamma), 8))
	return Jac384{
		x: x3
		y: y3
		z: z3
	}
}

// jac384_add computes p + q (Jacobian) and reports the exceptional-case
// flags (p is infinity / p == q / p == -q) as 0/1 integers for the caller's
// branchless correction.
fn jac384_add(p Jac384, q Jac384) (Jac384, u32, u32, u32) {
	z1z1 := fe384_mul(p.z, p.z)
	z2z2 := fe384_mul(q.z, q.z)
	u1 := fe384_mul(p.x, z2z2)
	u2 := fe384_mul(q.x, z1z1)
	s1 := fe384_mul(p.y, fe384_mul(q.z, z2z2))
	s2 := fe384_mul(q.y, fe384_mul(p.z, z1z1))
	h := fe384_sub(u2, u1)
	two_h := fe384_add(h, h)
	i_val := fe384_mul(two_h, two_h)
	j_val := fe384_mul(h, i_val)
	r_val := fe384_add(fe384_sub(s2, s1), fe384_sub(s2, s1))
	v_val := fe384_mul(u1, i_val)
	x3 := fe384_sub(fe384_sub(fe384_mul(r_val, r_val), j_val), fe384_add(v_val, v_val))
	y3 := fe384_sub(fe384_mul(r_val, fe384_sub(v_val, x3)), fe384_mul_small(fe384_mul(s1, j_val), 2))
	zsum := fe384_add(p.z, q.z)
	z3 := fe384_mul(fe384_sub(fe384_sub(fe384_mul(zsum, zsum), z1z1), z2z2), h)
	result := Jac384{
		x: x3
		y: y3
		z: z3
	}
	return result, fe384_is_zero(p.z), fe384_is_zero(h), fe384_is_zero(r_val)
}

fn jac384_select(cond u32, a Jac384, b Jac384) Jac384 {
	mask := u32(0) - cond
	mut r := Jac384{}
	for i in 0 .. 12 {
		r.x.d[i] = (a.x.d[i] & mask) | (b.x.d[i] & ~mask)
		r.y.d[i] = (a.y.d[i] & mask) | (b.y.d[i] & ~mask)
		r.z.d[i] = (a.z.d[i] & mask) | (b.z.d[i] & ~mask)
	}
	return r
}

// jac384_scalar_mul computes scalar * point (affine input) in Jacobian
// coordinates. The scalar is a [0, n) integer given as 48 big-endian bytes;
// all 384 bits are processed with identical operations plus branchless
// exceptional-case correction in the always-added step.
fn jac384_scalar_mul(scalar []u8, px Fe384, py Fe384) Jac384 {
	point := Jac384{
		x: px
		y: py
		z: fe384_one()
	}
	dbl_point := jac384_double(point)
	mut r := jac384_infinity()
	for t := 383; t >= 0; t-- {
		r = jac384_double(r)
		sum, z1_is_zero, h_is_zero, r_is_zero := jac384_add(r, point)
		eq_case := h_is_zero & r_is_zero
		mut desired := jac384_select(eq_case, dbl_point, sum)
		desired = jac384_select(z1_is_zero, point, desired)
		bit := u32((scalar[47 - t / 8] >> (t % 8)) & 1)
		r = jac384_select(bit, desired, r)
	}
	return r
}

fn jac384_to_affine(p Jac384) (Fe384, Fe384, bool) {
	if fe384_is_zero(p.z) == 1 {
		return p.x, p.y, false
	}
	zi := fe384_inv(p.z)
	zi2 := fe384_mul(zi, zi)
	zi3 := fe384_mul(zi2, zi)
	return fe384_mul(p.x, zi2), fe384_mul(p.y, zi3), true
}

fn fe384_generator() (Fe384, Fe384) {
	gx := fe384_from_limbs([u32(0x72760ab7), 0x3a545e38, 0xbf55296c, 0x5502f25d, 0x82542a38,
		0x59f741e0, 0x8ba79b98, 0x6e1d3b62, 0xf320ad74, 0x8eb1c71e, 0xbe8b0537, 0xaa87ca22])
	gy := fe384_from_limbs([u32(0x90ea0e5f), 0x7a431d7c, 0x1d7e819d, 0x0a60b1ce, 0xb5f0b8c0,
		0xe9da3113, 0x289a147c, 0xf8f41dbd, 0x9292dc29, 0x5d9e98bf, 0x96262c6f, 0x3617de4a])
	return gx, gy
}

// p384_scalar_valid reports whether the 48-byte big-endian scalar is in
// [1, n-1] (nonzero and below the curve order).
fn p384_scalar_valid(scalar []u8) bool {
	if scalar.len != 48 {
		return false
	}
	limbs := fe384_from_be(scalar)
	if fe384_is_zero(limbs) == 1 {
		return false
	}
	return fe384_limbs_lt(limbs.d, fe384_order_limbs) == 1
}

// secp384_public_from_scalar returns the uncompressed public point
// (0x04 || x || y, 65 bytes) for a P-384 scalar in [1, n-1].
fn p384_public_from_scalar(scalar []u8) ![]u8 {
	if scalar.len != 48 {
		return error('tls: invalid P-384 scalar length ${scalar.len}, expected 48')
	}
	if !p384_scalar_valid(scalar) {
		return error('tls: P-384 scalar is zero or >= curve order')
	}
	gx, gy := fe384_generator()
	x, y, ok := jac384_to_affine(jac384_scalar_mul(scalar, gx, gy))
	if !ok {
		return error('tls: P-384 public key computation produced the point at infinity')
	}
	mut out := []u8{cap: 97}
	out << u8(0x04)
	out << fe384_to_be(x)
	out << fe384_to_be(y)
	return out
}

// secp384_peer_point validates an uncompressed P-256 peer point (prefix,
// coordinates < p, on-curve) and returns its affine coordinates.
fn p384_peer_point(peer_pk []u8) !(Fe384, Fe384) {
	if peer_pk.len != 97 {
		return error('tls: invalid P-384 public key length ${peer_pk.len}, expected 97')
	}
	if peer_pk[0] != 0x04 {
		return error('tls: P-384 public key must be an uncompressed point')
	}
	px := fe384_from_be(peer_pk[1..49])
	py := fe384_from_be(peer_pk[49..97])
	if fe384_limbs_lt(px.d, fe384_prime_limbs) != 1 || fe384_limbs_lt(py.d, fe384_prime_limbs) != 1 {
		return error('tls: P-384 public key coordinates must be < p')
	}
	// On-curve check: y^2 == x^3 - 3x + b (mod p).
	y2 := fe384_mul(py, py)
	x3 := fe384_mul(fe384_mul(px, px), px)
	rhs := fe384_add(fe384_sub(x3, fe384_mul_small(px, 3)), fe384_from_limbs(fe384_curve_b_limbs))
	if fe384_is_zero(fe384_sub(y2, rhs)) != 1 {
		return error('tls: P-384 public key point is not on the curve')
	}
	return px, py
}

// secp384_shared_secret computes ECDH: scalar * peer point, returning the
// 48-byte big-endian X-coordinate. The peer point must be an uncompressed
// encoding with coordinates < p satisfying the curve equation.
fn p384_shared_secret(scalar []u8, peer_pk []u8) ![]u8 {
	if scalar.len != 48 {
		return error('tls: invalid P-384 scalar length ${scalar.len}, expected 48')
	}
	if !p384_scalar_valid(scalar) {
		return error('tls: P-384 scalar is zero or >= curve order')
	}
	px, py := p384_peer_point(peer_pk)!
	x, _, ok := jac384_to_affine(jac384_scalar_mul(scalar, px, py))
	if !ok {
		return error('tls: P-384 ECDH produced the point at infinity')
	}
	return fe384_to_be(x)
}

// p384_generate_keypair draws a fresh P-384 scalar via crypto.rand (retrying
// the negligible chance of an out-of-range draw) and returns (scalar, pub65).
fn p384_generate_keypair() !([]u8, []u8) {
	for _ in 0 .. 4 {
		scalar := rand.bytes(48)!
		if p384_scalar_valid(scalar) {
			return scalar, p384_public_from_scalar(scalar)!
		}
	}
	return error('tls: failed to draw a valid P-384 scalar')
}
