package types

import (
	"crypto/hpke"
	"errors"
	"fmt"
)

// HybridKeySize is an MLKEM1024-P384 HPKE public key's size: the ML-KEM-1024
// encapsulation key, then the uncompressed P-384 point.
const HybridKeySize = 1568 + 97

const hybridPrefix = "pq1024:"

// A HybridKey is an MLKEM1024-P384 HPKE public key, a member's or admin
// key's recipient key from [SchemaMLDSA87] on.
type HybridKey [HybridKeySize]byte

func (k *HybridKey) IsZero() bool { return *k == HybridKey{} }

// Validate reports whether k decodes as an MLKEM1024-P384 key.
func (k *HybridKey) Validate() error {
	if k.IsZero() {
		return errors.New("MLKEM1024-P384 key is zero")
	}
	if _, err := hpke.MLKEM1024P384().NewPublicKey(k[:]); err != nil {
		return fmt.Errorf("MLKEM1024-P384 key: %w", err)
	}
	return nil
}

func (k HybridKey) String() string                 { return hybridPrefix + b64.EncodeToString(k[:]) }
func (k HybridKey) MarshalText() ([]byte, error)   { return []byte(k.String()), nil }
func (k HybridKey) MarshalBinary() ([]byte, error) { return cloneArray(k[:]) }

func (k *HybridKey) UnmarshalText(text []byte) error {
	return unmarshalKeyText("MLKEM1024-P384 key", hybridPrefix, text, k[:])
}

func (k *HybridKey) UnmarshalBinary(b []byte) error {
	return unmarshalKeyBinary("MLKEM1024-P384 key", b, k[:])
}
