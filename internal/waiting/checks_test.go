package waiting

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

// resealedTo is c with plaintext as its body, sealed for admins as c's
// context asks, and signed again by signer: a copy only its signer could
// have made.
func resealedTo(t *testing.T, c *Change, plaintext []byte, signer types.PrivateIdentity, admins []types.AdminKey) *Change {
	t.Helper()
	forged := *c
	var key [secrets.KeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	var err error
	if forged.Body, err = sealBody(key, forged.context(), plaintext); err != nil {
		t.Fatal(err)
	}
	forged.Readers = nil
	for _, k := range admins {
		wrap, err := secrets.SealKeyTo(forged.context(), k.Public, *k.Recipient, key)
		if err != nil {
			t.Fatal(err)
		}
		forged.Readers = append(forged.Readers, Reader{Admin: k.Public, Key: wrap})
	}
	if forged.Sig, forged.PQ, forged.PQ87, err = signer.SignMsg(types.CurrentSchema, forged.signed()); err != nil {
		t.Fatal(err)
	}
	return &forged
}

// plaintextOf is what c's body holds, as admin opens it.
func plaintextOf(t *testing.T, c *Change, admin types.PrivateIdentity) []byte {
	t.Helper()
	priv, err := secrets.AdminRecipient(admin.Seed())
	if err != nil {
		t.Fatal(err)
	}
	key, err := secrets.OpenKey(c.context(), admin.Public(), priv, c.Readers[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := openBody(key, c.context(), c.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A copy sealing another record than the one its ID names does not open,
// though its signer signed both (waiting.pv: the record's hash is the ID).
func TestACopySealingAnotherRecordThanItNamesDoesNotOpen(t *testing.T) {
	alice, aliceKey := adminKey(t)
	admins := []types.AdminKey{aliceKey}
	keys := keysOf(admins)
	named := removal(t, alice)
	other := &types.AUM{Kind: types.KindRemoveNode, Prev: named.Prev, Subject: &subject,
		Epoch: &types.EpochRecord{Epoch: 2, Commit: types.Hash{3}}}
	if err := other.Sign(alice); err != nil {
		t.Fatal(err)
	}
	c, err := Seal(types.Hash{9}, types.CurrentSchema, named, admins, keys, alice, types.Identity{}, time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	o, err := Seal(types.Hash{9}, types.CurrentSchema, other, admins, keys, alice, types.Identity{}, time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resealedTo(t, c, plaintextOf(t, c, alice), alice, admins).Open(alice, keys); err != nil {
		t.Fatalf("the copy resealed as it was: %v", err)
	}
	if _, err := resealedTo(t, c, plaintextOf(t, o, alice), alice, admins).Open(alice, keys); err == nil {
		t.Fatal("a copy sealing another record than its ID names opened")
	}
}

// A copy naming another parent than its record's does not open.
func TestACopyNamingAnotherParentDoesNotOpen(t *testing.T) {
	alice, aliceKey := adminKey(t)
	admins := []types.AdminKey{aliceKey}
	c, err := Seal(types.Hash{9}, types.CurrentSchema, removal(t, alice), admins, keysOf(admins), alice, types.Identity{},
		time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c.Prev = types.Hash{4}
	if c.Sig, c.PQ, c.PQ87, err = alice.SignMsg(types.CurrentSchema, c.signed()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(alice, keysOf(admins)); err == nil {
		t.Fatal("a copy naming another parent than its record's opened")
	}
}

// A copy handed on by an admin key that did not sign its record does not
// open, though its proposer did (waiting.pv: the record verifies under the
// change's signer).
func TestACopyWhoseSignerDidNotSignTheRecordDoesNotOpen(t *testing.T) {
	alice, aliceKey := adminKey(t)
	bob, bobKey := adminKey(t)
	admins := []types.AdminKey{aliceKey, bobKey}
	c, err := Seal(types.Hash{9}, types.CurrentSchema, removal(t, alice), admins, keysOf(admins), bob, alice.Public(),
		time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(alice, keysOf(admins)); err == nil {
		t.Fatal("a copy whose signer did not sign the record opened")
	}
}
