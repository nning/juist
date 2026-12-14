package types

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"filippo.io/edwards25519"
)

// Key sizes, in bytes.
const (
	IdentitySize  = ed25519.PublicKeySize
	SigSize       = ed25519.SignatureSize
	SeedSize      = ed25519.SeedSize
	WGKeySize     = 32
	X25519KeySize = 32
	// MLKEMKeySize is an ML-KEM-768 encapsulation key's size.
	MLKEMKeySize = 1184
)

// Text forms are tagged so one key type pasted for another fails to parse.
const (
	identityPrefix = "nid:"
	wgPrefix       = "wg:"
	x25519Prefix   = "x25519:"
	mlkemPrefix    = "mlkem:"
)

var b64 = base64.RawURLEncoding

// An Identity is an Ed25519 public key naming a node or admin key, and its own
// key ID. A node's Identity is fixed while it is a member.
type Identity [IdentitySize]byte

// A Sig is an Ed25519 signature.
type Sig [SigSize]byte

// A WGKey is a WireGuard static public key.
type WGKey [WGKeySize]byte

// An X25519Key is the classical half of a node's HPKE recipient key.
type X25519Key [X25519KeySize]byte

// An MLKEMKey is an ML-KEM-768 encapsulation key, the post-quantum half of a
// node's HPKE recipient key.
type MLKEMKey [MLKEMKeySize]byte

// A Signature is one signature over an AUM, attributable to its signer so the
// log identifies a malicious admin; no aggregate or threshold signatures.
type Signature struct {
	// KeyID is the signer, node or admin key; which one a kind needs is
	// trust/log's to decide.
	KeyID Identity `cbor:"1,keyasint"`

	// PQ is the ML-DSA signature. Keys 2 and 4 are retired (pre-schema-18
	// Ed25519 signature, schema-18 signing key).
	PQ *PQSig `cbor:"3,keyasint"`

	// Key, Hybrid and Endorsement are, on a [KindCutOver] alone, the
	// signer's new keys, PQ being by Key: an admin key's [MemberKeys].
	// KeyEndorsement is its identity's endorsement of Key, which
	// [AdminKey.Endorsement] then holds.
	Key            *SigningKey `cbor:"5,keyasint,omitempty"`
	Hybrid         *HybridKey  `cbor:"6,keyasint,omitempty"`
	Endorsement    *PQSig      `cbor:"7,keyasint,omitempty"`
	KeyEndorsement *Sig        `cbor:"8,keyasint,omitempty"`
}

func (s *Signature) validate() error {
	switch {
	case s.PQ == nil:
		return errors.New("carries no signature")
	case s.PQ.IsZero():
		return errors.New("is zero")
	case (s.Key == nil) != (s.Hybrid == nil) || (s.Key == nil) != (s.Endorsement == nil) ||
		(s.Key == nil) != (s.KeyEndorsement == nil):
		return errors.New("carries part of its new keys")
	}
	if k := s.NewKeys(); k != nil {
		return k.Validate()
	}
	return nil
}

// NewKeys returns the signer's new keys a cut-over's signature carries, or
// nil.
func (s *Signature) NewKeys() *MemberKeys {
	if s.Key == nil || s.Hybrid == nil || s.Endorsement == nil {
		return nil
	}
	return &MemberKeys{Identity: s.KeyID, Signing: *s.Key, Hybrid: *s.Hybrid, Endorsement: *s.Endorsement}
}

func (s *Signature) clone() *Signature {
	out := *s
	out.PQ = clonePtr(s.PQ)
	out.Key = clonePtr(s.Key)
	out.Hybrid = clonePtr(s.Hybrid)
	out.Endorsement = clonePtr(s.Endorsement)
	out.KeyEndorsement = clonePtr(s.KeyEndorsement)
	return &out
}

func (i Identity) IsZero() bool { return i == Identity{} }

// Verify reports whether sig is i's signature over msg. crypto/ed25519 rejects
// non-canonical encodings, so every node reaches the same verdict.
func (i Identity) Verify(msg []byte, sig Sig) bool {
	return ed25519.Verify(ed25519.PublicKey(i[:]), msg, sig[:])
}

// Validate reports whether i is a usable signing key: non-zero, a valid point,
// and not of small order, for which anyone can forge signatures and quorum
// would not notice.
func (i Identity) Validate() error {
	if i.IsZero() {
		return errors.New("identity key is zero")
	}
	p, err := new(edwards25519.Point).SetBytes(i[:])
	if err != nil {
		return fmt.Errorf("identity key is not a valid Ed25519 point: %w", err)
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return errors.New("identity key has small order")
	}
	return nil
}

func (i Identity) String() string { return identityPrefix + b64.EncodeToString(i[:]) }

// ShortString returns an abbreviated form for logs and error messages.
func (i Identity) ShortString() string {
	s := b64.EncodeToString(i[:])
	return identityPrefix + s[:8] + "…"
}

// Compare orders identities bytewise: the canonical order of identity sets.
func (i Identity) Compare(other Identity) int { return bytes.Compare(i[:], other[:]) }

func (i Identity) MarshalText() ([]byte, error)   { return []byte(i.String()), nil }
func (i Identity) MarshalBinary() ([]byte, error) { return cloneArray(i[:]) }

func (i *Identity) UnmarshalText(text []byte) error {
	return unmarshalKeyText("identity key", identityPrefix, text, i[:])
}

func (i *Identity) UnmarshalBinary(b []byte) error {
	return unmarshalKeyBinary("identity key", b, i[:])
}

// ParseIdentity parses the text form produced by [Identity.String].
func ParseIdentity(s string) (Identity, error) {
	var i Identity
	err := i.UnmarshalText([]byte(s))
	return i, err
}

func (k WGKey) IsZero() bool                   { return k == WGKey{} }
func (k WGKey) String() string                 { return wgPrefix + b64.EncodeToString(k[:]) }
func (k WGKey) MarshalText() ([]byte, error)   { return []byte(k.String()), nil }
func (k WGKey) MarshalBinary() ([]byte, error) { return cloneArray(k[:]) }

func (k *WGKey) UnmarshalText(text []byte) error {
	return unmarshalKeyText("WireGuard key", wgPrefix, text, k[:])
}
func (k *WGKey) UnmarshalBinary(b []byte) error {
	return unmarshalKeyBinary("WireGuard key", b, k[:])
}

func (k X25519Key) IsZero() bool                   { return k == X25519Key{} }
func (k X25519Key) String() string                 { return x25519Prefix + b64.EncodeToString(k[:]) }
func (k X25519Key) MarshalText() ([]byte, error)   { return []byte(k.String()), nil }
func (k X25519Key) MarshalBinary() ([]byte, error) { return cloneArray(k[:]) }

func (k *X25519Key) UnmarshalText(text []byte) error {
	return unmarshalKeyText("X25519 key", x25519Prefix, text, k[:])
}
func (k *X25519Key) UnmarshalBinary(b []byte) error {
	return unmarshalKeyBinary("X25519 key", b, k[:])
}

func (k *MLKEMKey) IsZero() bool { return *k == MLKEMKey{} }

func (k MLKEMKey) String() string                 { return mlkemPrefix + b64.EncodeToString(k[:]) }
func (k MLKEMKey) MarshalText() ([]byte, error)   { return []byte(k.String()), nil }
func (k MLKEMKey) MarshalBinary() ([]byte, error) { return cloneArray(k[:]) }

func (k *MLKEMKey) UnmarshalText(text []byte) error {
	return unmarshalKeyText("ML-KEM key", mlkemPrefix, text, k[:])
}
func (k *MLKEMKey) UnmarshalBinary(b []byte) error {
	return unmarshalKeyBinary("ML-KEM key", b, k[:])
}

func (s Sig) IsZero() bool                   { return s == Sig{} }
func (s Sig) String() string                 { return b64.EncodeToString(s[:]) }
func (s Sig) MarshalText() ([]byte, error)   { return []byte(s.String()), nil }
func (s Sig) MarshalBinary() ([]byte, error) { return cloneArray(s[:]) }

func (s *Sig) UnmarshalText(text []byte) error {
	return unmarshalKeyText("signature", "", text, s[:])
}
func (s *Sig) UnmarshalBinary(b []byte) error {
	return unmarshalKeyBinary("signature", b, s[:])
}

// A PrivateIdentity is the secret half of an [Identity]. Admin keys never
// reach the daemon; hold one only for a signing operation.
type PrivateIdentity struct {
	priv ed25519.PrivateKey
	pq   *mldsa.PrivateKey // ML-DSA-44, derived from priv's seed
	pq87 *mldsa.PrivateKey // ML-DSA-87, likewise
}

func GenerateIdentity() (PrivateIdentity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return PrivateIdentity{}, fmt.Errorf("types: generating identity: %w", err)
	}
	return NewPrivateIdentity(priv.Seed())
}

// NewPrivateIdentity reconstructs an identity from [PrivateIdentity.Seed].
func NewPrivateIdentity(seed []byte) (PrivateIdentity, error) {
	if len(seed) != SeedSize {
		return PrivateIdentity{}, fmt.Errorf("types: identity seed is %d bytes, want %d", len(seed), SeedSize)
	}
	pq, err := signingKeyFromSeed(seed, LabelSigningSeed, mldsa.MLDSA44())
	if err != nil {
		return PrivateIdentity{}, fmt.Errorf("types: deriving the signing key: %w", err)
	}
	pq87, err := signingKeyFromSeed(seed, LabelSigningSeed87, mldsa.MLDSA87())
	if err != nil {
		return PrivateIdentity{}, fmt.Errorf("types: deriving the signing key: %w", err)
	}
	return PrivateIdentity{priv: ed25519.NewKeyFromSeed(seed), pq: pq, pq87: pq87}, nil
}

func (p PrivateIdentity) IsZero() bool { return p.priv == nil }

func (p PrivateIdentity) Public() Identity {
	var out Identity
	if p.priv == nil {
		return out
	}
	copy(out[:], p.priv.Public().(ed25519.PublicKey))
	return out
}

// Seed returns the private key's persistable form, which is secret.
func (p PrivateIdentity) Seed() []byte {
	if p.priv == nil {
		return nil
	}
	return p.priv.Seed()
}

func (p PrivateIdentity) Sign(msg []byte) (Sig, error) {
	var out Sig
	if p.priv == nil {
		return out, errors.New("types: signing with an empty identity")
	}
	copy(out[:], ed25519.Sign(p.priv, msg))
	return out, nil
}

func cloneArray(b []byte) ([]byte, error) { return slices.Clone(b), nil }

// clonePtr returns a pointer to a copy of *p, or nil for nil.
func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return new(*p)
}

// unmarshalKeyText decodes prefix + unpadded base64url into exactly dst.
func unmarshalKeyText(what, prefix string, text []byte, dst []byte) error {
	s := string(text)
	if prefix != "" {
		var ok bool
		s, ok = strings.CutPrefix(s, prefix)
		if !ok {
			return fmt.Errorf("types: %s must start with %q", what, prefix)
		}
	}
	if b64.DecodedLen(len(s)) != len(dst) {
		return fmt.Errorf("types: %s is %d base64 characters, want %d", what, len(s), b64.EncodedLen(len(dst)))
	}
	// The decode error also catches non-zero trailing bits, which would give
	// one key two text forms.
	n, err := b64.Decode(dst, []byte(s))
	if err != nil {
		return fmt.Errorf("types: decoding %s: %w", what, err)
	}
	if n != len(dst) {
		return fmt.Errorf("types: %s decoded to %d bytes, want %d", what, n, len(dst))
	}
	return nil
}

func unmarshalKeyBinary(what string, b []byte, dst []byte) error {
	if len(b) != len(dst) {
		return fmt.Errorf("types: %s is %d bytes, want %d", what, len(b), len(dst))
	}
	copy(dst, b)
	return nil
}
