// Package waiting is how a change to a network's log that waits for more
// votes travels between admin devices: sealed to the admins, and signed by
// the admin key that hands it on, so that a daemon can check and bound it
// without reading it. Nothing here authorizes anything: a change counts once
// its own signatures reach the quorum where it is applied.
package waiting

import (
	"cmp"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/nning/juist/internal/aead"
	"github.com/nning/juist/internal/malformed"
	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

// Limits on a change as it travels.
const (
	// MaxLifetime is how long a change may wait, from when it is handed on.
	MaxLifetime = 7 * 24 * time.Hour

	// MaxSize caps an encoded change: the largest record, sealed, and a key
	// for every admin.
	MaxSize = types.MaxRecordSize + types.MaxAdmins*(secrets.SealedKeySize+64) + types.SigSize + types.PQSigSize44 + types.PQSigSize87 + 4096

	// MaxAbout caps the devices a change is about.
	MaxAbout = 16

	maxNestedLevels = 4
	maxMapPairs     = 16
	saltSize        = 32
)

// A Change is one admin key's copy of a change waiting for votes.
type Change struct {
	// Network is the genesis hash, and Prev the record the change builds on:
	// once the log has moved past it, the change can no longer apply.
	Network types.Hash `cbor:"1,keyasint"`
	Prev    types.Hash `cbor:"2,keyasint"`

	// ID hashes the record's [types.AUM.SigHash] with the salt Body seals, so
	// that no carrier can try a record against it; a signer's copies of one
	// change share it however many signatures each carries.
	ID types.Hash `cbor:"3,keyasint"`

	// About are the devices the change is about, which are never sent it.
	About []types.Identity `cbor:"4,keyasint,omitempty"`

	// Issued and Expires are Unix seconds.
	Issued  int64 `cbor:"5,keyasint"`
	Expires int64 `cbor:"6,keyasint"`

	// Body is the salt and the record, sealed under a key each of Readers
	// holds sealed to that admin key's encryption key.
	Body    []byte   `cbor:"7,keyasint"`
	Readers []Reader `cbor:"8,keyasint"`

	// Signer is the admin key that hands the change on, and Sig its
	// signature over everything else; PQ its ML-DSA one.
	Signer types.Identity `cbor:"9,keyasint"`
	Sig    types.Sig      `cbor:"10,keyasint"`

	// Proposer is the admin key that handed the change on first, which the
	// record is signed by too.
	Proposer types.Identity `cbor:"11,keyasint"`

	PQ   *types.PQSig `cbor:"12,keyasint,omitempty"`
	PQ87 *types.PQSig `cbor:"13,keyasint,omitempty"`
}

// A Reader is an admin key the change is sealed to, and its key to the body.
type Reader struct {
	Admin types.Identity `cbor:"1,keyasint"`
	Key   []byte         `cbor:"2,keyasint"`
}

// ErrNoReaders is a change no admin key could be sent: none has an
// encryption key yet.
var ErrNoReaders = errors.New("no admin key has an encryption key to seal the change to")

// Seal hands on aum, a change to network, as signer, for proposer, or the
// signer where that is zero: sealed to every admin key of admins with an
// encryption key it can be sealed to, and expiring after ttl, at most
// [MaxLifetime], and signed by signer as the network at schema v asks. keyOf
// names the signing keys records are verified against.
func Seal(network types.Hash, v types.SchemaVersion, aum *types.AUM, admins []types.AdminKey,
	keyOf func(types.Identity) *types.SigningKey, signer types.PrivateIdentity, proposer types.Identity, now time.Time,
	ttl time.Duration) (*Change, error) {
	if aum.Prev == nil {
		return nil, errors.New("waiting: a genesis does not wait in a network")
	}
	if !proposer.IsZero() && !aum.VerifySignature(proposer, keyOf(proposer)) {
		return nil, errors.New("waiting: the proposer has not signed the record")
	}
	salt, err := saltOf(signer, aum)
	if err != nil {
		return nil, err
	}
	c := &Change{
		Network:  network,
		Prev:     *aum.Prev,
		ID:       idOf(salt, aum),
		About:    AboutOf(aum),
		Issued:   now.Unix(),
		Expires:  now.Add(min(ttl, MaxLifetime)).Unix(),
		Signer:   signer.Public(),
		Proposer: cmp.Or(proposer, signer.Public()),
	}
	record, err := aum.Encode()
	if err != nil {
		return nil, err
	}
	body := slices.Concat(salt[:], record)
	var key [secrets.KeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, fmt.Errorf("waiting: drawing a key: %w", err)
	}
	if c.Body, err = sealBody(key, c.context(), body); err != nil {
		return nil, err
	}
	for _, k := range admins {
		if k.Recipient == nil {
			continue
		}
		// One admin's unusable key must not stop the change reaching the rest.
		if wrap, err := secrets.SealKeyTo(c.context(), k.Public, *k.Recipient, key); err == nil {
			c.Readers = append(c.Readers, Reader{Admin: k.Public, Key: wrap})
		}
	}
	if len(c.Readers) == 0 {
		return nil, ErrNoReaders
	}
	slices.SortFunc(c.Readers, func(a, b Reader) int { return a.Admin.Compare(b.Admin) })
	if c.Sig, c.PQ, c.PQ87, err = signer.SignMsg(v, c.signed()); err != nil {
		return nil, err
	}
	return c, c.validate()
}

// ID is the ID of the copies of aum that signer hands on.
func ID(signer types.PrivateIdentity, aum *types.AUM) (types.Hash, error) {
	salt, err := saltOf(signer, aum)
	return idOf(salt, aum), err
}

// saltOf derives the salt from signer's seed, so that its copies of one
// change share an ID and a later one replaces the last where it is held.
func saltOf(signer types.PrivateIdentity, aum *types.AUM) (salt [saltSize]byte, err error) {
	h := aum.SigHash()
	k, err := hkdf.Key(sha256.New, signer.Seed(), nil, types.LabelWaitingSalt+"\x00"+string(h[:]), saltSize)
	if err != nil {
		return salt, fmt.Errorf("waiting: deriving a salt: %w", err)
	}
	return [saltSize]byte(k), nil
}

func idOf(salt [saltSize]byte, aum *types.AUM) types.Hash {
	h := aum.SigHash()
	return sha256.Sum256(slices.Concat([]byte(types.LabelWaitingID+"\x00"), salt[:], h[:]))
}

// AboutOf lists the devices a change is about: whose record it changes or
// removes.
func AboutOf(aum *types.AUM) []types.Identity {
	if aboutSubject[aum.Kind] {
		return []types.Identity{*aum.Subject}
	}
	return nil
}

// aboutSubject is, for every kind, whether its subject is the device whose
// record it changes.
var aboutSubject = map[types.Kind]bool{
	types.KindGenesis:           false,
	types.KindAddNode:           false,
	types.KindRemoveNode:        true,
	types.KindSetNodeRoutes:     true,
	types.KindRotateNodeKey:     true,
	types.KindRotateIdentity:    true,
	types.KindAddAdminKey:       false,
	types.KindRemoveAdminKey:    false,
	types.KindSetQuorum:         false,
	types.KindCheckpoint:        false,
	types.KindEpochBump:         false,
	types.KindSchemaUpgrade:     false,
	types.KindSetVouchers:       false,
	types.KindSetHolder:         false,
	types.KindRenumberNetwork:   false,
	types.KindRenumberNode:      true,
	types.KindRetireAddresses:   false,
	types.KindRenameNetwork:     false,
	types.KindSetAdminRecipient: false,
	types.KindSetNodeNames:      true,
	types.KindSetDomain:         false,
	types.KindSetPublished:      true,
	types.KindRenameNode:        true,
	types.KindDisable:           false,
	types.KindSetPolicy:         false,
	types.KindSetPublicDERP:     false,
	types.KindCutOver:           false,
}

// Open reads the change as the admin key admin, and checks that it is what
// its signer said: the record it names, carrying the signer's signature,
// checked against the signing key keyOf names.
func (c *Change) Open(admin types.PrivateIdentity, keyOf func(types.Identity) *types.SigningKey) (_ types.AUM, err error) {
	defer malformed.Recover(&err)
	id := admin.Public()
	i := slices.IndexFunc(c.Readers, func(r Reader) bool { return r.Admin == id })
	if i < 0 {
		return types.AUM{}, fmt.Errorf("waiting: not sealed to %v", id.ShortString())
	}
	priv, err := secrets.AdminRecipient(admin.Seed())
	if err != nil {
		return types.AUM{}, err
	}
	aum, err := c.openRecord(id, priv, c.Readers[i].Key)
	switch {
	case err != nil:
		return types.AUM{}, err
	case aum.Prev == nil || *aum.Prev != c.Prev:
		return types.AUM{}, errNotNamed
	case !aum.VerifySignature(c.Signer, keyOf(c.Signer)) || !aum.VerifySignature(c.Proposer, keyOf(c.Proposer)):
		return types.AUM{}, errors.New("waiting: the record does not carry its signer's and proposer's signatures")
	case !slices.Equal(AboutOf(&aum), c.About):
		return types.AUM{}, errors.New("waiting: the change is about other devices than its copy says")
	}
	return aum, nil
}

var errNotNamed = errors.New("waiting: the record is not the change its copy names")

// openRecord opens the record as the admin key id and checks that it is the
// one the ID names: with the salt sealed beside it, or, where a build before
// salts sealed it, by its SigHash alone.
func (c *Change) openRecord(id types.Identity, priv *secrets.PrivateKeys, wrapped []byte) (types.AUM, error) {
	context, salted := c.context(), true
	key, err := secrets.OpenKey(context, id, priv, wrapped)
	if err != nil {
		context, salted = c.unsaltedContext(), false
		if key, err = secrets.OpenKey(context, id, priv, wrapped); err != nil {
			return types.AUM{}, fmt.Errorf("waiting: %w", err)
		}
	}
	body, err := openBody(key, context, c.Body)
	if err != nil {
		return types.AUM{}, err
	}
	var salt [saltSize]byte
	if salted {
		if len(body) < saltSize {
			return types.AUM{}, errors.New("waiting: a body without its salt")
		}
		salt, body = [saltSize]byte(body), body[saltSize:]
	}
	aum, err := types.DecodeUnsignedAUM(body)
	switch {
	case err != nil:
		return types.AUM{}, fmt.Errorf("waiting: %w", err)
	case salted && idOf(salt, &aum) != c.ID, !salted && aum.SigHash() != c.ID:
		return types.AUM{}, errNotNamed
	}
	return aum, nil
}

// SealedTo reports whether the change is sealed to the admin key id.
func (c *Change) SealedTo(id types.Identity) bool {
	return slices.ContainsFunc(c.Readers, func(r Reader) bool { return r.Admin == id })
}

// IsAbout reports whether the change is about the device id.
func (c *Change) IsAbout(id types.Identity) bool { return slices.Contains(c.About, id) }

// Encode returns the change's canonical encoding.
func (c *Change) Encode() ([]byte, error) {
	b, err := encMode.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("waiting: encoding: %w", err)
	}
	return b, nil
}

// Hash names one copy of a change, by its encoding.
func Hash(encoded []byte) types.Hash { return sha256.Sum256(encoded) }

// Decode decodes a change and checks its shape and its signer's Ed25519
// signature, which every copy carries. Whether the signer is an admin, its
// ML-DSA signature ([Change.VerifyPQ]), and whether the
// change still fits the log, the caller decides against the log.
func Decode(b []byte) (_ *Change, err error) {
	defer malformed.Recover(&err)
	c, err := types.DecodeCanonical[Change](decMode, b, MaxSize)
	if err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	if !c.Signer.Verify(c.signed(), c.Sig) {
		return nil, errors.New("waiting: the signer's signature does not verify")
	}
	return &c, nil
}

// VerifyPQ checks the signer's ML-DSA signature against key, the signing key
// the log names for it.
func (c *Change) VerifyPQ(key *types.SigningKey) error {
	if !types.VerifyMsg(key, c.signed(), c.PQ, c.PQ87) {
		return errors.New("waiting: the signer's ML-DSA signature does not verify")
	}
	return nil
}

func (c *Change) validate() error {
	switch {
	case c.Network.IsZero() || c.Prev.IsZero() || c.ID.IsZero():
		return errors.New("waiting: a change names no network, parent or record")
	case len(c.About) > MaxAbout:
		return fmt.Errorf("waiting: a change about %d devices", len(c.About))
	case c.Issued <= 0 || c.Expires <= c.Issued || c.Expires-c.Issued > int64(MaxLifetime/time.Second):
		return errors.New("waiting: a change that expires before it is issued, or waits too long")
	case len(c.Readers) == 0 || len(c.Readers) > types.MaxAdmins:
		return fmt.Errorf("waiting: a change sealed to %d admin keys", len(c.Readers))
	}
	if err := c.Signer.Validate(); err != nil {
		return fmt.Errorf("waiting: signer: %w", err)
	}
	if err := c.Proposer.Validate(); err != nil {
		return fmt.Errorf("waiting: proposer: %w", err)
	}
	for i, r := range c.Readers {
		if i > 0 && c.Readers[i-1].Admin.Compare(r.Admin) >= 0 {
			return errors.New("waiting: readers are not sorted and unique")
		}
		if len(r.Key) != types.SealedSecretSize && len(r.Key) != types.SealedSecretSize1024 {
			return fmt.Errorf("waiting: a reader's key is %d bytes", len(r.Key))
		}
	}
	return nil
}

// signed is what the signer signs: the change without its signature, under
// a label of its own.
func (c *Change) signed() []byte {
	unsigned := *c
	unsigned.Sig, unsigned.PQ, unsigned.PQ87 = types.Sig{}, nil, nil
	b, err := encMode.Marshal(&unsigned)
	if err != nil {
		panic(fmt.Sprintf("waiting: encoding a change: %v", err))
	}
	h := sha256.Sum256(append([]byte(types.LabelWaitingChange+"\x00"), b...))
	return h[:]
}

// context binds the sealed body and its keys to one network and one change.
func (c *Change) context() []byte {
	return slices.Concat([]byte(types.LabelWaitingSalted+"\x00"), c.Network[:], c.ID[:])
}

// unsaltedContext is the context of a body a build before salts sealed: the
// record alone, named by its SigHash.
func (c *Change) unsaltedContext() []byte {
	return slices.Concat([]byte(types.LabelWaitingBody+"\x00"), c.Network[:], c.ID[:])
}

// sealBody encrypts the body under key, a fresh one per change, the context
// as additional data.
func sealBody(key [secrets.KeySize]byte, context, plaintext []byte) ([]byte, error) {
	return aead.SealAD(key, context, plaintext)
}

func openBody(key [secrets.KeySize]byte, context, body []byte) ([]byte, error) {
	pt, err := aead.OpenAD(key, context, body)
	if err != nil {
		return nil, fmt.Errorf("waiting: opening the record: %w", err)
	}
	return pt, nil
}

var encMode = func() cbor.EncMode {
	m, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(fmt.Sprintf("waiting: building CBOR encoder: %v", err))
	}
	return m
}()

var decMode = func() cbor.DecMode {
	m, err := types.StrictDecOptions(maxNestedLevels, types.MaxAdmins, maxMapPairs).DecMode()
	if err != nil {
		panic(fmt.Sprintf("waiting: building CBOR decoder: %v", err))
	}
	return m
}()
