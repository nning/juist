package waiting

import (
	"bytes"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

func adminKey(t testing.TB) (types.PrivateIdentity, types.AdminKey) {
	t.Helper()
	priv, err := types.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := secrets.AdminRecipient(priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	r, err := keys.Recipient(types.CurrentSchema)
	if err != nil {
		t.Fatal(err)
	}
	return priv, types.AdminKey{Public: priv.Public(), Votes: 1, Recipient: &r, Signing: new(priv.SigningKey87()),
		Endorsement: priv.Endorsement(types.CurrentSchema)}
}

// subject is the device the removals here are about.
var subject = func() types.Identity {
	id, err := types.GenerateIdentity()
	if err != nil {
		panic(err)
	}
	return id.Public()
}()

func removal(t testing.TB, signer types.PrivateIdentity) *types.AUM {
	t.Helper()
	aum := &types.AUM{Kind: types.KindRemoveNode, Prev: &types.Hash{1}, Subject: &subject,
		Epoch: &types.EpochRecord{Epoch: 2, Commit: types.Hash{2}}}
	if err := aum.Sign(signer); err != nil {
		t.Fatal(err)
	}
	return aum
}

// A change sealed to admins travels as bytes, and opens for each of them to
// the record it was, and for no other key.
func TestAChangeOpensForItsAdminsAlone(t *testing.T) {
	alice, aliceKey := adminKey(t)
	bob, bobKey := adminKey(t)
	carol, _ := adminKey(t)
	network := types.Hash{9}
	aum := removal(t, alice)
	keys := keysOf([]types.AdminKey{aliceKey, bobKey})
	c, err := Seal(network, types.CurrentSchema, aum, []types.AdminKey{aliceKey, bobKey, {Public: carol.Public(), Votes: 1}}, keys, alice, types.Identity{},
		time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsAbout(subject) || c.SealedTo(carol.Public()) {
		t.Fatalf("about %v, sealed to %v", c.About, c.Readers)
	}
	b, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []types.PrivateIdentity{alice, bob} {
		rec, err := got.Open(k, keys)
		if err != nil || rec.SigHash() != aum.SigHash() || !rec.VerifySignature(alice.Public(), aliceKey.Signing) {
			t.Fatalf("%v opened %v, %v", k.Public().ShortString(), rec.Kind, err)
		}
	}
	// Carol has no encryption key in the log, so nothing is sealed to her;
	// a device's keys, which hold the group secret, open nothing either.
	if _, err := got.Open(carol, keys); err == nil {
		t.Fatal("a key the change is not sealed to opened it")
	}
	device, err := secrets.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got.Readers {
		if _, err := secrets.OpenKey(got.context(), r.Admin, device, r.Key); err == nil {
			t.Fatal("a device's keys opened a change sealed to an admin")
		}
	}
}

// A copy whose bytes were changed after it was signed is refused, and so is
// one its signer signed but that breaks the bounds on a copy.
func TestAChangedCopyIsRefused(t *testing.T) {
	alice, aliceKey := adminKey(t)
	c, err := Seal(types.Hash{9}, types.CurrentSchema, removal(t, alice), []types.AdminKey{aliceKey}, keysOf([]types.AdminKey{aliceKey}), alice, types.Identity{}, time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mutated := func(change func(*Change), resign bool) []byte {
		copied := *c
		copied.About = append([]types.Identity(nil), c.About...)
		copied.Readers = append([]Reader(nil), c.Readers...)
		change(&copied)
		if resign {
			if copied.Sig, err = alice.Sign(copied.signed()); err != nil {
				t.Fatal(err)
			}
		}
		b, err := copied.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, change := range map[string]func(*Change){
		"a later expiry": func(c *Change) { c.Expires++ },
		"fewer devices":  func(c *Change) { c.About = nil },
		"another parent": func(c *Change) { c.Prev = types.Hash{3} },
		"another body":   func(c *Change) { c.Body = append([]byte{c.Body[0] ^ 0xff}, c.Body[1:]...) },
	} {
		if _, err := Decode(mutated(change, false)); err == nil {
			t.Errorf("%s, not signed again: decoded", name)
		}
	}
	for name, change := range map[string]func(*Change){
		"a lifetime too long": func(c *Change) { c.Expires = c.Issued + int64(MaxLifetime/time.Second) + 1 },
		"a lifetime that overflows": func(c *Change) {
			c.Expires = c.Issued + int64(math.MaxInt64/int64(time.Second)) + 1
		},
		"issued before 1970": func(c *Change) { c.Issued, c.Expires = -10, 10 },
		"about too many devices": func(c *Change) {
			c.About = make([]types.Identity, MaxAbout+1)
			for i := range c.About {
				c.About[i] = subject
			}
		},
		"readers twice":    func(c *Change) { c.Readers = append(c.Readers, c.Readers[0]) },
		"a short key":      func(c *Change) { c.Readers[0].Key = c.Readers[0].Key[1:] },
		"sealed to nobody": func(c *Change) { c.Readers = nil },
	} {
		if _, err := Decode(mutated(change, true)); err == nil {
			t.Errorf("%s, signed by its signer: decoded", name)
		}
	}
	b, _ := c.Encode()
	if _, err := Decode(append(b, 0)); err == nil {
		t.Error("trailing bytes decoded")
	}
	if _, err := Decode(mutated(func(*Change) {}, true)); err != nil {
		t.Fatalf("the copy as it was, signed again: %v", err)
	}
}

// An admin key whose encryption key cannot be sealed to is left out, rather
// than stopping every change from being carried.
func TestAnUnusableReaderIsLeftOut(t *testing.T) {
	alice, aliceKey := adminKey(t)
	bad := types.RecipientKey{X25519: types.X25519Key{9}}
	for i := range bad.MLKEM {
		bad.MLKEM[i] = 0xff
	}
	c, err := Seal(types.Hash{9}, types.CurrentSchema, removal(t, alice), []types.AdminKey{aliceKey,
		{Public: subject, Votes: 1, Recipient: &bad}}, keysOf([]types.AdminKey{aliceKey,
		{Public: subject, Votes: 1, Recipient: &bad}}), alice, types.Identity{}, time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatalf("a reader with an unusable key stopped the change: %v", err)
	}
	if !c.SealedTo(alice.Public()) || c.SealedTo(subject) {
		t.Fatalf("sealed to %v", c.Readers)
	}
}

// A signer who lies about which devices a change is about, or seals another
// record than it names, is found out where the change is opened.
func TestASignerLyingAboutItsChangeIsFoundOut(t *testing.T) {
	alice, aliceKey := adminKey(t)
	aum := removal(t, alice)
	c, err := Seal(types.Hash{9}, types.CurrentSchema, aum, []types.AdminKey{aliceKey}, keysOf([]types.AdminKey{aliceKey}), alice, types.Identity{}, time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c.About = nil
	if c.Sig, err = alice.Sign(c.signed()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(alice, keysOf([]types.AdminKey{aliceKey})); err == nil || !strings.Contains(err.Error(), "other devices") {
		t.Fatalf("a copy hiding whom it is about: %v", err)
	}
	unsigned := *aum
	unsigned.Signatures = nil
	c, err = Seal(types.Hash{9}, types.CurrentSchema, &unsigned, []types.AdminKey{aliceKey}, keysOf([]types.AdminKey{aliceKey}), alice, types.Identity{}, time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(alice, keysOf([]types.AdminKey{aliceKey})); err == nil {
		t.Fatal("a copy of a record its signer did not sign opened")
	}
	if _, err := Seal(types.Hash{9}, types.CurrentSchema, aum, []types.AdminKey{{Public: alice.Public(), Votes: 1}}, keysOf([]types.AdminKey{{Public: alice.Public(), Votes: 1}}), alice, types.Identity{},
		time.Unix(1000, 0), time.Hour); err != ErrNoReaders {
		t.Fatalf("sealed to admins without encryption keys: %v", err)
	}
}

// A copy naming as its proposer a key that did not sign the record is found
// out where it is opened.
func TestAProposerWhoDidNotSignIsFoundOut(t *testing.T) {
	alice, aliceKey := adminKey(t)
	bob, bobKey := adminKey(t)
	if _, err := Seal(types.Hash{9}, types.CurrentSchema, removal(t, alice), []types.AdminKey{aliceKey}, keysOf([]types.AdminKey{aliceKey, bobKey}), alice, bob.Public(),
		time.Unix(1000, 0), time.Hour); err == nil {
		t.Fatal("sealed a copy naming a proposer who did not sign the record")
	}
	c, err := Seal(types.Hash{9}, types.CurrentSchema, removal(t, alice), []types.AdminKey{aliceKey}, keysOf([]types.AdminKey{aliceKey}), alice, types.Identity{},
		time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c.Proposer = bob.Public()
	if c.Sig, err = alice.Sign(c.signed()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(alice, keysOf([]types.AdminKey{aliceKey, bobKey})); err == nil {
		t.Fatal("a copy naming a proposer who did not sign it opened")
	}
}

// Every kind is decided on whether it is about the device it names.
func TestEveryKindIsDecidedOnWhomItIsAbout(t *testing.T) {
	for k := types.Kind(1); k != 0; k++ {
		if strings.HasPrefix(k.String(), "kind?") {
			continue
		}
		if _, ok := aboutSubject[k]; !ok {
			t.Errorf("%v is not decided on whether it is about its subject", k)
		}
	}
	id := types.Identity{1}
	if got := AboutOf(&types.AUM{Kind: types.KindRenameNode, Subject: &id}); len(got) != 1 || got[0] != id {
		t.Errorf("a rename is about %v", got)
	}
}

// keysOf names admins' signing keys, as the log does.
func keysOf(admins []types.AdminKey) func(types.Identity) *types.SigningKey {
	return func(id types.Identity) *types.SigningKey {
		for _, k := range admins {
			if k.Public == id {
				return k.Signing
			}
		}
		return nil
	}
}

// A copy is held to its signer's ML-DSA signature: one signed by Ed25519
// alone, which a quantum computer forges, is refused.
func TestACopySignedByEd25519AloneIsRefused(t *testing.T) {
	alice, aliceKey := adminKey(t)
	key := alice.SigningKey87()
	c, err := Seal(types.Hash{9}, types.CurrentSchema, removal(t, alice), []types.AdminKey{aliceKey}, keysOf([]types.AdminKey{aliceKey}), alice,
		types.Identity{}, time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyPQ(&key); err != nil {
		t.Fatalf("a copy signed by both keys: %v", err)
	}
	edOnly := *c
	edOnly.PQ, edOnly.PQ87 = nil, nil
	if err := edOnly.VerifyPQ(&key); err == nil {
		t.Fatal("a copy signed by Ed25519 alone verified")
	}
}

// adminRemoval is a change whose record holds no epoch record, so that a
// daemon could list every candidate; signed by signers.
func adminRemoval(t testing.TB, signers ...types.PrivateIdentity) *types.AUM {
	t.Helper()
	aum := &types.AUM{Kind: types.KindRemoveAdminKey, Prev: &types.Hash{1}, Subject: &subject}
	for _, s := range signers {
		if err := aum.Sign(s); err != nil {
			t.Fatal(err)
		}
	}
	return aum
}

// A daemon carrying a change cannot tell which it is by hashing each
// candidate record: no part of the copy is the record's hash. One key's
// copies of one change share an ID, so that a later one replaces the last.
func TestAChangesIDDoesNotNameItsRecord(t *testing.T) {
	alice, aliceKey := adminKey(t)
	bob, bobKey := adminKey(t)
	admins := []types.AdminKey{aliceKey, bobKey}
	aum := adminRemoval(t, alice, bob)
	seal := func(signer types.PrivateIdentity, at int64) *Change {
		c, err := Seal(types.Hash{9}, types.CurrentSchema, aum, admins, keysOf(admins), signer, alice.Public(), time.Unix(at, 0), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := seal(alice, 1000)
	h := aum.SigHash()
	b, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if c.ID == h || bytes.Contains(b, h[:]) {
		t.Fatal("a copy carries its record's hash, which names the record")
	}
	if again := seal(alice, 2000); again.ID != c.ID {
		t.Error("one key's copies of one change name it by different IDs")
	}
	if rec, err := seal(bob, 1000).Open(alice, keysOf(admins)); err != nil || rec.SigHash() != h {
		t.Fatalf("another admin's copy opened to %v, %v", rec.Kind, err)
	}
}

// resealed is c named by id, its body sealed under the salted context or the
// one before salts, to admin alone, and signed again by signer.
func resealed(t *testing.T, c *Change, id types.Hash, salted bool, body []byte, admin types.AdminKey,
	signer types.PrivateIdentity) *Change {
	t.Helper()
	out := *c
	out.ID = id
	context := out.unsaltedContext()
	if salted {
		context = out.context()
	}
	key := [secrets.KeySize]byte{7}
	wrap, err := secrets.SealKeyTo(context, admin.Public, *admin.Recipient, key)
	if err != nil {
		t.Fatal(err)
	}
	out.Readers = []Reader{{Admin: admin.Public, Key: wrap}}
	if out.Body, err = sealBody(key, context, body); err != nil {
		t.Fatal(err)
	}
	if out.Sig, out.PQ, out.PQ87, err = signer.SignMsg(types.CurrentSchema, out.signed()); err != nil {
		t.Fatal(err)
	}
	return &out
}

// A reader takes a record only where the copy's ID names it, with the salt
// sealed beside it, so a signer cannot have one change counted as another.
func TestAReaderRefusesARecordItsIDDoesNotName(t *testing.T) {
	alice, aliceKey := adminKey(t)
	keys := keysOf([]types.AdminKey{aliceKey})
	aum := adminRemoval(t, alice)
	c, err := Seal(types.Hash{9}, types.CurrentSchema, aum, []types.AdminKey{aliceKey}, keys, alice, types.Identity{}, time.Unix(1000, 0),
		time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	record, err := aum.Encode()
	if err != nil {
		t.Fatal(err)
	}
	other := adminRemoval(t)
	other.Subject = &aliceKey.Public
	if err := other.Sign(alice); err != nil {
		t.Fatal(err)
	}
	otherRecord, err := other.Encode()
	if err != nil {
		t.Fatal(err)
	}
	salt, err := saltOf(alice, aum)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := resealed(t, c, c.ID, true, slices.Concat(salt[:], record), aliceKey, alice).Open(alice, keys); err != nil ||
		got.SigHash() != aum.SigHash() {
		t.Fatalf("the copy as sealed, sealed again: %v", err)
	}
	for name, copied := range map[string]*Change{
		"another salt":   resealed(t, c, c.ID, true, slices.Concat(make([]byte, saltSize), record), aliceKey, alice),
		"another record": resealed(t, c, c.ID, true, slices.Concat(salt[:], otherRecord), aliceKey, alice),
		"no salt":        resealed(t, c, c.ID, true, record[:saltSize-1], aliceKey, alice),
		"the record's hash as its ID": resealed(t, c, aum.SigHash(), true, slices.Concat(salt[:], record), aliceKey,
			alice),
		"the salted ID, sealed as before salts": resealed(t, c, c.ID, false, record, aliceKey, alice),
	} {
		if _, err := copied.Open(alice, keys); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

// A copy a build before salts sealed, named by its record's hash, still
// opens, and only to the record that hash names.
func TestACopySealedBeforeSaltsOpens(t *testing.T) {
	alice, aliceKey := adminKey(t)
	keys := keysOf([]types.AdminKey{aliceKey})
	aum := adminRemoval(t, alice)
	c, err := Seal(types.Hash{9}, types.CurrentSchema, aum, []types.AdminKey{aliceKey}, keys, alice, types.Identity{}, time.Unix(1000, 0),
		time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	record, err := aum.Encode()
	if err != nil {
		t.Fatal(err)
	}
	old := resealed(t, c, aum.SigHash(), false, record, aliceKey, alice)
	if got, err := old.Open(alice, keys); err != nil || got.SigHash() != aum.SigHash() {
		t.Fatalf("a copy sealed before salts: %v", err)
	}
	other := *aum
	other.Subject = &aliceKey.Public
	if _, err := resealed(t, c, other.SigHash(), false, record, aliceKey, alice).Open(alice, keys); err == nil {
		t.Fatal("a copy sealed before salts opened to a record its ID does not name")
	}
}
