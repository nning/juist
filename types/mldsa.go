package types

import (
	"cmp"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
)

// ML-DSA sizes, in bytes, of the two parameter sets juist signs with.
const (
	SigningKeySize44 = mldsa.MLDSA44PublicKeySize
	PQSigSize44      = mldsa.MLDSA44SignatureSize
	SigningKeySize87 = mldsa.MLDSA87PublicKeySize
	PQSigSize87      = mldsa.MLDSA87SignatureSize
)

// A SigningKey is an ML-DSA public key, ML-DSA-44 or ML-DSA-87 as its
// length says: what verifies an identity's signatures. The zero SigningKey
// is none.
type SigningKey struct{ b string }

// A PQSig is an ML-DSA signature, of either parameter set.
type PQSig struct{ b string }

// params is the parameter set a key or signature of n bytes belongs to.
func params(n int, key bool) (mldsa.Parameters, bool) {
	switch {
	case key && n == SigningKeySize44, !key && n == PQSigSize44:
		return mldsa.MLDSA44(), true
	case key && n == SigningKeySize87, !key && n == PQSigSize87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// NewSigningKey takes b as a signing key, refusing a length of neither
// parameter set.
func NewSigningKey(b []byte) (SigningKey, error) {
	if _, ok := params(len(b), true); !ok {
		return SigningKey{}, fmt.Errorf("types: signing key is %d bytes, want %d or %d", len(b), SigningKeySize44,
			SigningKeySize87)
	}
	return SigningKey{string(b)}, nil
}

func (k *SigningKey) IsZero() bool { return k.b == "" }

// Bytes returns the key's encoding.
func (k SigningKey) Bytes() []byte { return []byte(k.b) }

// Is87 reports whether k is an ML-DSA-87 key.
func (k SigningKey) Is87() bool { return len(k.b) == SigningKeySize87 }

// Validate reports whether k decodes as an ML-DSA public key.
func (k *SigningKey) Validate() error {
	if k.IsZero() {
		return fmt.Errorf("signing key is zero")
	}
	p, ok := params(len(k.b), true)
	if !ok {
		return fmt.Errorf("signing key is %d bytes", len(k.b))
	}
	if _, err := mldsa.NewPublicKey(p, []byte(k.b)); err != nil {
		return fmt.Errorf("signing key: %w", err)
	}
	return nil
}

// Verify reports whether sig is a valid signature by k over msg; a signature
// of the other parameter set is not.
func (k *SigningKey) Verify(msg []byte, sig *PQSig) bool {
	p, ok := params(len(k.b), true)
	if sig == nil || !ok {
		return false
	}
	pk, err := mldsa.NewPublicKey(p, []byte(k.b))
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, msg, []byte(sig.b), nil) == nil
}

func (k SigningKey) MarshalBinary() ([]byte, error) { return k.Bytes(), nil }

func (k *SigningKey) UnmarshalBinary(b []byte) error {
	key, err := NewSigningKey(b)
	if err != nil {
		return err
	}
	*k = key
	return nil
}

// NewPQSig takes b as a signature, refusing a length of neither parameter
// set.
func NewPQSig(b []byte) (PQSig, error) {
	if _, ok := params(len(b), false); !ok {
		return PQSig{}, fmt.Errorf("types: ML-DSA signature is %d bytes, want %d or %d", len(b), PQSigSize44, PQSigSize87)
	}
	return PQSig{string(b)}, nil
}

func (s *PQSig) IsZero() bool { return s.b == "" || strings.Count(s.b, "\x00") == len(s.b) }

// Bytes returns the signature's encoding.
func (s PQSig) Bytes() []byte                  { return []byte(s.b) }
func (s PQSig) MarshalBinary() ([]byte, error) { return s.Bytes(), nil }

func (s *PQSig) UnmarshalBinary(b []byte) error {
	sig, err := NewPQSig(b)
	if err != nil {
		return err
	}
	*s = sig
	return nil
}

// signingKeyFromSeed derives an identity's ML-DSA key of params from its
// Ed25519 seed, so that whatever holds the one holds the other.
func signingKeyFromSeed(seed []byte, label string, params mldsa.Parameters) (*mldsa.PrivateKey, error) {
	s, err := hkdf.Key(sha256.New, seed, nil, label, mldsa.PrivateKeySize)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPrivateKey(params, s)
}

// SigningKey44 returns the identity's ML-DSA-44 public key.
func (p PrivateIdentity) SigningKey44() SigningKey { return publicOf(p.pq) }

// SigningKey87 returns the identity's ML-DSA-87 public key.
func (p PrivateIdentity) SigningKey87() SigningKey { return publicOf(p.pq87) }

// SigningKeyAt returns the key a network at schema v names the identity by.
func (p PrivateIdentity) SigningKeyAt(v SchemaVersion) SigningKey {
	if v >= SchemaMLDSA87 {
		return p.SigningKey87()
	}
	return p.SigningKey44()
}

func publicOf(k *mldsa.PrivateKey) SigningKey {
	if k == nil {
		return SigningKey{}
	}
	return SigningKey{string(k.PublicKey().Bytes())}
}

// SignPQAt signs msg, deterministically, with the ML-DSA key a network at
// schema v names the identity by.
func (p PrivateIdentity) SignPQAt(v SchemaVersion, msg []byte) (PQSig, error) {
	if v >= SchemaMLDSA87 {
		return signPQ(p.pq87, msg)
	}
	return signPQ(p.pq, msg)
}

func signPQ(k *mldsa.PrivateKey, msg []byte) (PQSig, error) {
	if k == nil {
		return PQSig{}, fmt.Errorf("types: signing with an empty identity")
	}
	sig, err := k.SignDeterministic(msg, nil)
	if err != nil {
		return PQSig{}, err
	}
	return PQSig{string(sig)}, nil
}

// Endorse signs, by Ed25519, that the identity's signing key of a network at
// schema v is its own.
func (p PrivateIdentity) Endorse(v SchemaVersion) (Sig, error) {
	k := p.SigningKeyAt(v)
	h := endorsement(p.Public(), &k)
	return p.Sign(h[:])
}

// Endorsement returns [PrivateIdentity.Endorse]'s signature, nil for an
// empty identity.
func (p PrivateIdentity) Endorsement(v SchemaVersion) *Sig {
	e, err := p.Endorse(v)
	if err != nil {
		return nil
	}
	return &e
}

// VerifyEndorsement reports whether sig is i's endorsement of key.
func (i Identity) VerifyEndorsement(key *SigningKey, sig Sig) bool {
	h := endorsement(i, key)
	return i.Verify(h[:], sig)
}

func endorsement(id Identity, key *SigningKey) Hash {
	return hashLabeled(LabelEndorsement, id[:], key.Bytes())
}

// EndorseNewKeys signs, by the identity's ML-DSA-44 key, that its ML-DSA-87
// key and recipient key are its own: how they enter at the cut-over. A
// member's names its current recipient key cur, so that it lapses when the
// member rotates; an admin key's, signed on the cut-over itself, names none.
func (p PrivateIdentity) EndorseNewKeys(hybrid *HybridKey, cur *RecipientKey) (PQSig, error) {
	k := p.SigningKey87()
	h := newKeysEndorsement(p.Public(), &k, hybrid, cur)
	return signPQ(p.pq, h[:])
}

// VerifyNewKeys reports whether sig is old's endorsement, for id, of key and
// hybrid, naming cur.
func VerifyNewKeys(id Identity, old, key *SigningKey, hybrid *HybridKey, cur *RecipientKey, sig *PQSig) bool {
	if old == nil || key == nil || hybrid == nil {
		return false
	}
	h := newKeysEndorsement(id, key, hybrid, cur)
	return old.Verify(h[:], sig)
}

func newKeysEndorsement(id Identity, key *SigningKey, hybrid *HybridKey, cur *RecipientKey) Hash {
	parts := [][]byte{id[:], key.Bytes(), hybrid[:]}
	if cur != nil {
		parts = append(parts, cur.X25519[:], cur.MLKEM[:])
	}
	return hashLabeled(LabelNewKeys, parts...)
}

// SignMsg signs msg by Ed25519 and by ML-DSA-44, and, in a network at
// [SchemaNewKeys] or above, by ML-DSA-87, as messages between members are.
func (p PrivateIdentity) SignMsg(v SchemaVersion, msg []byte) (sig Sig, pq44, pq87 *PQSig, err error) {
	if sig, err = p.Sign(msg); err != nil {
		return sig, nil, nil, err
	}
	s44, err := signPQ(p.pq, msg)
	if err != nil {
		return Sig{}, nil, nil, err
	}
	if v < SchemaNewKeys {
		return sig, &s44, nil, nil
	}
	s87, err := signPQ(p.pq87, msg)
	if err != nil {
		return Sig{}, nil, nil, err
	}
	return sig, &s44, &s87, nil
}

// ValidateMsgSigs checks a message's ML-DSA signatures' shape: each absent
// or of its parameter set, and not zero.
func ValidateMsgSigs(pq44, pq87 *PQSig) error {
	switch {
	case pq44 != nil && (pq44.IsZero() || len(pq44.b) != PQSigSize44):
		return errors.New("carries a malformed ML-DSA-44 signature")
	case pq87 != nil && (pq87.IsZero() || len(pq87.b) != PQSigSize87):
		return errors.New("carries a malformed ML-DSA-87 signature")
	}
	return nil
}

// VerifyMsg reports whether the ML-DSA signature of key's parameter set,
// pq44 or pq87, is key's over msg.
func VerifyMsg(key *SigningKey, msg []byte, pq44, pq87 *PQSig) bool {
	if key == nil {
		return false
	}
	if key.Is87() {
		return key.Verify(msg, pq87)
	}
	return key.Verify(msg, pq44)
}

// AdminKeyText is an admin key's hand-over form: identity, then signing key
// and endorsement for a network below [SchemaMLDSA87] and for one at it,
// dot-separated.
func AdminKeyText(priv PrivateIdentity) (string, error) {
	out := priv.Public().String()
	for _, v := range []SchemaVersion{SchemaMLDSA87 - 1, SchemaMLDSA87} {
		e, err := priv.Endorse(v)
		if err != nil {
			return "", err
		}
		k := priv.SigningKeyAt(v)
		out += "." + b64.EncodeToString(k.Bytes()) + "." + b64.EncodeToString(e[:])
	}
	return out, nil
}

// ParseAdminKey parses [AdminKeyText], or an identity alone, which names no
// signing key, returning the signing key a network at schema v takes; one
// whose endorsement does not verify is refused.
func ParseAdminKey(s string, v SchemaVersion) (Identity, *SigningKey, *Sig, error) {
	parts := strings.Split(s, ".")
	id, err := ParseIdentity(parts[0])
	if err != nil || len(parts) == 1 {
		return id, nil, nil, err
	}
	if len(parts) != 3 && len(parts) != 5 {
		return Identity{}, nil, nil, errors.New("types: an admin key is an identity, then signing keys and endorsements")
	}
	var key *SigningKey
	var e *Sig
	for i := 1; i < len(parts); i += 2 {
		var k SigningKey
		var sig Sig
		raw, err := b64.DecodeString(parts[i])
		if err == nil {
			k, err = NewSigningKey(raw)
		}
		if err := cmp.Or(err, unmarshalKeyText("endorsement", "", []byte(parts[i+1]), sig[:]), k.Validate()); err != nil {
			return Identity{}, nil, nil, err
		}
		if !id.VerifyEndorsement(&k, sig) {
			return Identity{}, nil, nil, errors.New("types: the key's signing key is not the one it endorsed")
		}
		if k.Is87() == (v >= SchemaMLDSA87) {
			key, e = &k, &sig
		}
	}
	if key == nil {
		return Identity{}, nil, nil, fmt.Errorf("types: the key names no signing key for %v", v)
	}
	return id, key, e, nil
}
