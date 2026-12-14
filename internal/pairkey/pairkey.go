// Package pairkey derives the preshared key each pair of members mixes into
// its WireGuard handshakes, so that tunnel traffic recorded today stays
// confidential against a quantum computer later.
//
// A pair starts on a group key, which every member holding the epoch's group
// secret can derive ([Group]), and moves to a pair key ([Pair]), which no
// third member can: the leader seals to the follower's recipient key, the
// follower encapsulates to an ML-KEM-1024 and a FrodoKEM-976 key the leader
// draws for the generation and forgets, so a device stolen later opens no
// generation it no longer holds, and the key holds while either KEM does.
// docs/07-embedding-notes.md, "The preshared-key path", says why the exchange
// runs as it does.
package pairkey

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/nning/juist/types"
)

// A Key is a WireGuard preshared key. The zero Key is none.
type Key [32]byte

// IsZero reports whether k is no key.
func (k Key) IsZero() bool { return k == Key{} }

// A Stage is what a pair's handshakes mix in.
type Stage uint8

const (
	// StageNone is no preshared key: towards a peer that announces none.
	StageNone Stage = iota
	// StageUnknown is a key nobody holds: the pair's epoch is one this node
	// keeps nothing of, so no handshake completes.
	StageUnknown
	// StageGroup is a key from the group secret.
	StageGroup
	// StagePair is a key the pair alone holds.
	StagePair
)

func (s Stage) String() string {
	switch s {
	case StageNone:
		return "none"
	case StageUnknown:
		return "no key in common"
	case StageGroup:
		return "group key"
	case StagePair:
		return "pair key"
	}
	return fmt.Sprintf("stage?<%d>", uint8(s))
}

// Group is the key the members with WireGuard keys a and b use in epoch,
// whose seed ([secrets.Secret.PSKSeed]) is seed.
func Group(seed [32]byte, epoch uint64, a, b types.WGKey) Key {
	lo, hi := a, b
	if string(hi[:]) < string(lo[:]) {
		lo, hi = hi, lo
	}
	info := append([]byte(types.LabelPSKGroup+"\x00"), lo[:]...)
	info = append(info, hi[:]...)
	return Key(expand(seed[:], binary.BigEndian.AppendUint64(nil, epoch), info))
}

// Unknown is a key no peer holds, drawn per process: a peer given it
// completes no handshake, where the zero key would complete one without.
var Unknown = func() Key {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		panic(fmt.Sprintf("pairkey: drawing: %v", err))
	}
	return k
}()

// A Side is one member of a pair, as the log names it.
type Side struct {
	ID types.Identity
	WG types.WGKey
}

// derive is a generation's pair key under label from the KEMs' secrets and
// their ciphertexts and keys, transcript, each of a length its exchange
// fixes; group is the pair's group key in the generation's epoch, so the
// result needs every secret and the group secret.
func derive(network types.Hash, leader, follower types.WGKey, gen, epoch uint64, group Key, label string,
	secrets, transcript [][]byte) Key {
	var ikm []byte
	for _, s := range secrets {
		ikm = append(ikm, s...)
	}
	h := sha256.New()
	for _, b := range transcript {
		h.Write(b)
	}
	info := append([]byte(label+"\x00"), network[:]...)
	info = append(info, leader[:]...)
	info = append(info, follower[:]...)
	info = binary.BigEndian.AppendUint64(info, gen)
	info = binary.BigEndian.AppendUint64(info, epoch)
	info = h.Sum(info)
	return Key(expand(ikm, group[:], info))
}

// deriveMLKEM is the pair key of the exchanges by ML-KEM-768 alone: sharedL
// is what the leader encapsulated, ctL its ciphertext, ek the key it drew
// for the generation, nil in the older exchange, and sharedF and ctF the
// follower's.
func deriveMLKEM(network types.Hash, leader, follower types.WGKey, gen, epoch uint64, group Key,
	sharedL, ctL, ek, sharedF, ctF []byte) Key {
	label := types.LabelPSKPairFS
	if ek == nil {
		label = types.LabelPSKPair
	}
	return derive(network, leader, follower, gen, epoch, group, label, [][]byte{sharedL, sharedF}, [][]byte{ctL, ek, ctF})
}

// deriveKEMs is the pair key of the exchange past the cut-over: sealed is
// the HPKE exporter secret of enc, the leader's seal to the follower's
// recipient key, and mlkem and frodo what the follower encapsulated to the
// keys ek and frodoEK the leader drew, in ct and frodoCT.
func deriveKEMs(network types.Hash, leader, follower types.WGKey, gen, epoch uint64, group Key,
	sealed, mlkem, frodo, enc, ek, frodoEK, ct, frodoCT []byte) Key {
	return derive(network, leader, follower, gen, epoch, group, types.LabelPSKPairKEMs,
		[][]byte{sealed, mlkem, frodo}, [][]byte{enc, ek, frodoEK, ct, frodoCT})
}

// Who confirms a key, in its confirmation.
const (
	roleLeader   = "leader"
	roleFollower = "follower"
)

// checkSize is the length of a key confirmation.
const checkSize = 16

// check confirms holding k, as role says who confirms: neither side moves to
// a key the other has not shown it derived alike.
func check(k Key, role string) []byte {
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte(types.LabelPSKCheck + "\x00" + role))
	return m.Sum(nil)[:checkSize]
}

func expand(secret, salt, info []byte) []byte {
	out, err := hkdf.Key(sha256.New, secret, salt, string(info), 32)
	if err != nil {
		// HKDF-SHA256 fails on lengths over 255 blocks alone.
		panic(fmt.Sprintf("pairkey: deriving: %v", err))
	}
	return out
}

// encapsulate draws a secret for the holder of the ML-KEM-768 or
// ML-KEM-1024 key pub.
func encapsulate(pub []byte) (shared, ct []byte, err error) {
	var ek interface{ Encapsulate() ([]byte, []byte) }
	if len(pub) == mlkem.EncapsulationKeySize1024 {
		ek, err = mlkem.NewEncapsulationKey1024(pub)
	} else {
		ek, err = mlkem.NewEncapsulationKey768(pub)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("pairkey: the peer's ML-KEM key: %w", err)
	}
	shared, ct = ek.Encapsulate()
	return shared, ct, nil
}

// hybridEncSize is the length of a seal to a recipient key: an ML-KEM-1024
// ciphertext and an uncompressed P-384 point.
const hybridEncSize = mlkem.CiphertextSize1024 + 97

// sealInfo binds a seal to the network and the pair.
func sealInfo(network types.Hash, leader, follower types.WGKey) []byte {
	info := append([]byte(types.LabelPSKPairSeal+"\x00"), network[:]...)
	info = append(info, leader[:]...)
	return append(info, follower[:]...)
}

// seal draws a secret for the holder of the recipient key pub, an HPKE
// exporter secret, and its encapsulation.
func seal(pub *types.HybridKey, info []byte) (shared, enc []byte, err error) {
	if pub == nil {
		return nil, nil, errors.New("pairkey: the peer has no recipient key")
	}
	pk, err := hpke.MLKEM1024P384().NewPublicKey(pub[:])
	if err != nil {
		return nil, nil, fmt.Errorf("pairkey: the peer's recipient key: %w", err)
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ExportOnly(), info)
	if err != nil {
		return nil, nil, fmt.Errorf("pairkey: sealing: %w", err)
	}
	shared, err = s.Export(types.LabelPSKPairSeal, 32)
	return shared, enc, err
}

// unseal is the secret enc carries to the holder of priv.
func unseal(priv hpke.PrivateKey, enc, info []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("pairkey: no recipient key")
	}
	r, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.ExportOnly(), info)
	if err != nil {
		return nil, fmt.Errorf("pairkey: opening the peer's seal: %w", err)
	}
	return r.Export(types.LabelPSKPairSeal, 32)
}

// Leads reports whether the member with WireGuard key self drives the
// exchange with the one with peer: the lower key does, which an identity
// rotation keeps.
func Leads(self, peer types.WGKey) bool { return string(self[:]) < string(peer[:]) }
