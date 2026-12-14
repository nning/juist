// Package frodokem implements FrodoKEM-976-SHAKE, the standard variant with
// a salt, as the FrodoKEM team's reference (github.com/microsoft/PQCrypto-LWEKE)
// and ISO's draft specify it.
package frodokem

import (
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

const (
	n         = 976
	nbar      = 8
	extracted = 3 // bits per entry of mu
	lenSeedA  = 16
	lenSec    = 24 // s, mu, k, pkh and the shared key
	lenSeedSE = 48
	lenSalt   = 48

	// EncapsulationKeySize is the size of an encapsulation key.
	EncapsulationKeySize = lenSeedA + 2*n*nbar
	// CiphertextSize is the size of a ciphertext.
	CiphertextSize = 2*nbar*n + 2*nbar*nbar + lenSalt
	// SharedKeySize is the size of a shared key.
	SharedKeySize = lenSec

	keySeedSize   = lenSec + lenSeedSE + lenSeedA
	encapSeedSize = lenSec + lenSalt
)

// cdf is T_chi for FrodoKEM-976.
var cdf = [...]uint16{5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767}

// A DecapsulationKey is a FrodoKEM-976-SHAKE private key.
type DecapsulationKey struct {
	s   [lenSec]byte
	pk  []byte           // seedA || b
	st  [nbar * n]uint16 // S transposed
	pkh [lenSec]byte
}

// GenerateKey draws a key.
func GenerateKey() (*DecapsulationKey, error) {
	var seed [keySeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return newKey(&seed), nil
}

// EncapsulationKey returns the public key.
func (dk *DecapsulationKey) EncapsulationKey() []byte { return append([]byte(nil), dk.pk...) }

// Encapsulate draws a shared key for the holder of ek and its ciphertext.
func Encapsulate(ek []byte) (shared, ct []byte, err error) {
	if len(ek) != EncapsulationKeySize {
		return nil, nil, errors.New("frodokem: invalid encapsulation key length")
	}
	var seed [encapSeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, nil, err
	}
	shared, ct = encapsulate(ek, &seed)
	return shared, ct, nil
}

// Decapsulate returns the shared key ct carries; a ciphertext not made for
// dk yields a key unrelated to the sender's, not an error.
func (dk *DecapsulationKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != CiphertextSize {
		return nil, errors.New("frodokem: invalid ciphertext length")
	}
	c1, c2, salt := ct[:2*nbar*n], ct[2*nbar*n:2*nbar*n+2*nbar*nbar], ct[2*nbar*n+2*nbar*nbar:]
	var bp [nbar * n]uint16
	var c [nbar * nbar]uint16
	unpack(bp[:], c1)
	unpack(c[:], c2)

	// M = C - B'S
	var m [nbar * nbar]uint16
	for i := range nbar {
		for k := range nbar {
			var acc uint16
			row, col := bp[i*n:(i+1)*n], dk.st[k*n:(k+1)*n]
			for j := range n {
				acc += row[j] * col[j]
			}
			m[i*nbar+k] = c[i*nbar+k] - acc
		}
	}
	var mu [lenSec]byte
	decode(&mu, &m)

	seedSE, k := derive(dk.pkh[:], mu[:], salt)
	b1, b2 := cipher(dk.pk, &seedSE, &mu)
	equal := subtle.ConstantTimeCompare(c1, b1) & subtle.ConstantTimeCompare(c2, b2)
	kbar := dk.s
	subtle.ConstantTimeCopy(equal, kbar[:], k[:])
	return shake256(SharedKeySize, c1, c2, salt, kbar[:]), nil
}

func newKey(seed *[keySeedSize]byte) *DecapsulationKey {
	dk := &DecapsulationKey{}
	copy(dk.s[:], seed[:lenSec])
	seedSE, z := seed[lenSec:lenSec+lenSeedSE], seed[lenSec+lenSeedSE:]
	seedA := shake256(lenSeedA, z)

	r := noise(0x5f, seedSE, 2*n*nbar)
	sample(dk.st[:], r[:n*nbar])
	e := r[n*nbar:]
	sample(e, e)

	// B = AS + E
	var b [n * nbar]uint16
	genA(seedA, func(i int, row []uint16) {
		for k := range nbar {
			var acc uint16
			col := dk.st[k*n : (k+1)*n]
			for j := range n {
				acc += row[j] * col[j]
			}
			b[i*nbar+k] = acc + e[i*nbar+k]
		}
	})
	dk.pk = make([]byte, EncapsulationKeySize)
	copy(dk.pk, seedA)
	pack(dk.pk[lenSeedA:], b[:])
	copy(dk.pkh[:], shake256(lenSec, dk.pk))
	clear(r)
	return dk
}

func encapsulate(ek []byte, seed *[encapSeedSize]byte) (shared, ct []byte) {
	var mu [lenSec]byte
	copy(mu[:], seed[:lenSec])
	salt := seed[lenSec:]
	pkh := shake256(lenSec, ek)
	seedSE, k := derive(pkh, mu[:], salt)
	c1, c2 := cipher(ek, &seedSE, &mu)
	ct = make([]byte, 0, CiphertextSize)
	ct = append(append(append(ct, c1...), c2...), salt...)
	return shake256(SharedKeySize, c1, c2, salt, k[:]), ct
}

// derive is seedSE || k = SHAKE256(pkh || mu || salt).
func derive(pkh, mu, salt []byte) (seedSE [lenSeedSE]byte, k [lenSec]byte) {
	out := shake256(lenSeedSE+lenSec, pkh, mu, salt)
	copy(seedSE[:], out)
	copy(k[:], out[lenSeedSE:])
	clear(out)
	return seedSE, k
}

// cipher is c1 = Pack(S'A + E') and c2 = Pack(S'B + E” + Encode(mu)).
func cipher(ek []byte, seedSE *[lenSeedSE]byte, mu *[lenSec]byte) (c1, c2 []byte) {
	r := noise(0x96, seedSE[:], 2*nbar*n+nbar*nbar)
	defer clear(r)
	sp, ep, epp := r[:nbar*n], r[nbar*n:2*nbar*n], r[2*nbar*n:]
	sample(r, r)

	bp := ep // B' = S'A + E', accumulated onto E'
	genA(ek[:lenSeedA], func(j int, row []uint16) {
		for i := range nbar {
			s := sp[i*n+j]
			out := bp[i*n : (i+1)*n]
			for col := range n {
				out[col] += s * row[col]
			}
		}
	})

	var b [n * nbar]uint16
	unpack(b[:], ek[lenSeedA:])
	var c [nbar * nbar]uint16
	encode(&c, mu)
	for i := range nbar {
		for k := range nbar {
			acc := epp[i*nbar+k]
			for j := range n {
				acc += sp[i*n+j] * b[j*nbar+k]
			}
			c[i*nbar+k] += acc
		}
	}
	c1 = make([]byte, 2*nbar*n)
	c2 = make([]byte, 2*nbar*nbar)
	pack(c1, bp)
	pack(c2, c[:])
	return c1, c2
}

// genA calls f with each row of A, generated from seedA by SHAKE128.
func genA(seedA []byte, f func(i int, row []uint16)) {
	var in [2 + lenSeedA]byte
	copy(in[2:], seedA)
	buf := make([]byte, 2*n)
	row := make([]uint16, n)
	h := sha3.NewSHAKE128()
	for i := range n {
		binary.LittleEndian.PutUint16(in[:], uint16(i))
		h.Reset()
		h.Write(in[:])
		h.Read(buf)
		for j := range row {
			row[j] = binary.LittleEndian.Uint16(buf[2*j:])
		}
		f(i, row)
	}
}

// noise is count 16-bit values of SHAKE256(domain || seed).
func noise(domain byte, seed []byte, count int) []uint16 {
	buf := shake256(2*count, []byte{domain}, seed)
	out := make([]uint16, count)
	for i := range out {
		out[i] = binary.LittleEndian.Uint16(buf[2*i:])
	}
	clear(buf)
	return out
}

// sample maps each of r to the error distribution, into out, in constant
// time.
func sample(out, r []uint16) {
	for i, v := range r {
		prnd, sign := v>>1, v&1
		var e uint16
		for _, t := range cdf[:len(cdf)-1] {
			e += (t - prnd) >> 15
		}
		out[i] = (-sign ^ e) + sign
	}
}

// encode spreads mu's bits, three per entry, to the top of each entry.
func encode(c *[nbar * nbar]uint16, mu *[lenSec]byte) {
	for g := range nbar * nbar / 8 {
		v := uint32(mu[3*g]) | uint32(mu[3*g+1])<<8 | uint32(mu[3*g+2])<<16
		for k := range 8 {
			c[8*g+k] = uint16(v>>(extracted*k)&7) << (16 - extracted)
		}
	}
}

func decode(mu *[lenSec]byte, m *[nbar * nbar]uint16) {
	for g := range nbar * nbar / 8 {
		var v uint32
		for k := range 8 {
			v |= uint32((m[8*g+k]+1<<(15-extracted))>>(16-extracted)&7) << (extracted * k)
		}
		mu[3*g], mu[3*g+1], mu[3*g+2] = byte(v), byte(v>>8), byte(v>>16)
	}
}

func pack(out []byte, v []uint16) {
	for i, x := range v {
		binary.BigEndian.PutUint16(out[2*i:], x)
	}
}

func unpack(out []uint16, b []byte) {
	for i := range out {
		out[i] = binary.BigEndian.Uint16(b[2*i:])
	}
}

func shake256(size int, parts ...[]byte) []byte {
	h := sha3.NewSHAKE256()
	for _, p := range parts {
		h.Write(p)
	}
	out := make([]byte, size)
	h.Read(out)
	return out
}
