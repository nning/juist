package frodokem

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// katDigest is the SHA-256 of KAT/PQCkemKAT_31296_shake.rsp in
// github.com/microsoft/PQCrypto-LWEKE, FrodoKEM/, at e1edeb3a.
const katDigest = "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0"

// drbg is NIST's AES-256 CTR DRBG as the KAT generator's rng.c has it.
type drbg struct{ key, v []byte }

func newDRBG(seed []byte) *drbg {
	d := &drbg{key: make([]byte, 32), v: make([]byte, 16)}
	d.update(seed)
	return d
}

func (d *drbg) block(out []byte) {
	for j := 15; j >= 0; j-- {
		d.v[j]++
		if d.v[j] != 0 {
			break
		}
	}
	c, err := aes.NewCipher(d.key)
	if err != nil {
		panic(err)
	}
	c.Encrypt(out, d.v)
}

func (d *drbg) update(provided []byte) {
	temp := make([]byte, 48)
	for i := range 3 {
		d.block(temp[16*i:])
	}
	for i := range provided {
		temp[i] ^= provided[i]
	}
	d.key, d.v = temp[:32], temp[32:]
}

func (d *drbg) read(out []byte) {
	var b [16]byte
	for i := 0; i < len(out); i += 16 {
		d.block(b[:])
		copy(out[i:], b[:])
	}
	d.update(nil)
}

// referenceSK is the reference's encoding of a private key.
func referenceSK(dk *DecapsulationKey) []byte {
	out := append(append([]byte(nil), dk.s[:]...), dk.pk...)
	for _, v := range dk.st {
		out = binary.LittleEndian.AppendUint16(out, v)
	}
	return append(out, dk.pkh[:]...)
}

// The 100 KATs of the reference, regenerated from NIST's DRBG, are its
// file byte for byte.
func TestKnownAnswers(t *testing.T) {
	t.Parallel()
	entropy := make([]byte, 48)
	for i := range entropy {
		entropy[i] = byte(i)
	}
	master := newDRBG(entropy)
	var rsp strings.Builder
	rsp.WriteString("# FrodoKEM-976-SHAKE\n\n")
	for count := range 100 {
		seed := make([]byte, 48)
		master.read(seed)
		rng := newDRBG(seed)
		var ks [keySeedSize]byte
		rng.read(ks[:])
		dk := newKey(&ks)
		var es [encapSeedSize]byte
		rng.read(es[:])
		ss, ct := encapsulate(dk.EncapsulationKey(), &es)
		got, err := dk.Decapsulate(ct)
		if err != nil || !bytes.Equal(got, ss) {
			t.Fatalf("count %d: decapsulated %x, %v; encapsulated %x", count, got, err, ss)
		}
		up := func(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }
		fmt.Fprintf(&rsp, "count = %d\nseed = %s\npk = %s\nsk = %s\nct = %s\nss = %s\n\n",
			count, up(seed), up(dk.pk), up(referenceSK(dk)), up(ct), up(ss))
		if count == 0 && up(ss) != "5B6E5A69A3D5F8E75EEA3A6E95595ED0278DA55B8B373142" {
			t.Fatalf("count 0: shared key %s", up(ss))
		}
	}
	if sum := sha256.Sum256([]byte(rsp.String())); hex.EncodeToString(sum[:]) != katDigest {
		t.Fatalf("the KATs hash to %x, the reference's to %s", sum, katDigest)
	}
}

func TestSizes(t *testing.T) {
	if EncapsulationKeySize != 15632 || CiphertextSize != 15792 || SharedKeySize != 24 {
		t.Fatalf("sizes %d, %d, %d", EncapsulationKeySize, CiphertextSize, SharedKeySize)
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	dk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ss, ct, err := Encapsulate(dk.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	got, err := dk.Decapsulate(ct)
	if err != nil || !bytes.Equal(got, ss) || len(ss) != SharedKeySize || len(ct) != CiphertextSize {
		t.Fatalf("decapsulated %x, %v; want %x", got, err, ss)
	}
}

// A ciphertext altered anywhere yields another key, which is the
// reference's implicit rejection: SHAKE256 over the ciphertext and s.
func TestAlteredCiphertextIsRejectedImplicitly(t *testing.T) {
	t.Parallel()
	dk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ss, ct, err := Encapsulate(dk.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{0, 2*nbar*n - 1, 2 * nbar * n, CiphertextSize - lenSalt - 1, CiphertextSize - 1} {
		bad := bytes.Clone(ct)
		bad[at] ^= 1
		got, err := dk.Decapsulate(bad)
		if err != nil {
			t.Fatal(err)
		}
		if want := shake256(SharedKeySize, bad[:2*nbar*n], bad[2*nbar*n:CiphertextSize-lenSalt],
			bad[CiphertextSize-lenSalt:], dk.s[:]); !bytes.Equal(got, want) || bytes.Equal(got, ss) {
			t.Fatalf("byte %d altered: got %x, want the rejection key %x", at, got, want)
		}
	}
}

func TestLengthsAreChecked(t *testing.T) {
	dk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Encapsulate(dk.EncapsulationKey()[1:]); err == nil {
		t.Fatal("a short key was taken")
	}
	if _, err := dk.Decapsulate(make([]byte, CiphertextSize+1)); err == nil {
		t.Fatal("a long ciphertext was taken")
	}
}

func BenchmarkGenerateKey(b *testing.B) {
	for b.Loop() {
		if _, err := GenerateKey(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncapsulate(b *testing.B) {
	dk, _ := GenerateKey()
	ek := dk.EncapsulationKey()
	for b.Loop() {
		if _, _, err := Encapsulate(ek); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecapsulate(b *testing.B) {
	dk, _ := GenerateKey()
	_, ct, _ := Encapsulate(dk.EncapsulationKey())
	for b.Loop() {
		if _, err := dk.Decapsulate(ct); err != nil {
			b.Fatal(err)
		}
	}
}

// Any ciphertext of the right length decapsulates, to one key.
func FuzzDecapsulate(f *testing.F) {
	var seed [keySeedSize]byte
	dk := newKey(&seed)
	_, ct, err := Encapsulate(dk.EncapsulationKey())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(ct[:64], 0)
	f.Fuzz(func(t *testing.T, patch []byte, at int) {
		bad := bytes.Clone(ct)
		if at < 0 {
			at = -at
		}
		copy(bad[at%CiphertextSize:], patch)
		a, err := dk.Decapsulate(bad)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := dk.Decapsulate(bad)
		if !bytes.Equal(a, b) || len(a) != SharedKeySize {
			t.Fatalf("decapsulated %x, then %x", a, b)
		}
	})
}
