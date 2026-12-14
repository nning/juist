package waiting

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/nning/juist/internal/modelspec"
	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

// A waiting change is named, sealed and signed over what models/waiting.pv
// says.
func TestAChangeFollowsItsModel(t *testing.T) {
	spec, err := modelspec.Read("../../models/waiting.pv")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range spec.Mismatches(map[string]string{
		"LabelWaitingChange": types.LabelWaitingChange,
		"LabelWaitingKey":    types.LabelWaitingKey,
		"LabelWaitingSalted": types.LabelWaitingSalted,
		"LabelWaitingBody":   types.LabelWaitingBody,
		"LabelWaitingSalt":   types.LabelWaitingSalt,
		"LabelWaitingID":     types.LabelWaitingID,
		"LabelAdminX25519":   types.LabelAdminX25519,
	}) {
		t.Error(m)
	}
	join := func(name string, v map[string][]byte) []byte {
		t.Helper()
		b, err := spec.Join(name, v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	alice, aliceKey := adminKey(t)
	aum := adminRemoval(t, alice)
	h := aum.SigHash()
	salt, err := saltOf(alice, aum)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hkdf.Key(sha256.New, alice.Seed(), nil, string(join("saltInfo", map[string][]byte{"sighash": h[:]})),
		saltSize)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(salt[:], want) {
		t.Error("a change's salt is not the model's")
	}
	if id := sha256.Sum256(join("id", map[string][]byte{"salt": salt[:], "sighash": h[:]})); idOf(salt, aum) != id {
		t.Error("a change's ID is not the model's")
	}

	c, err := Seal(types.Hash{9}, types.CurrentSchema, aum, []types.AdminKey{aliceKey}, keysOf([]types.AdminKey{aliceKey}), alice,
		types.Identity{}, time.Unix(1000, 0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	v := map[string][]byte{"network": c.Network[:], "id": c.ID[:]}
	if !bytes.Equal(c.context(), join("context", v)) {
		t.Error("a change's context is not the model's")
	}
	if !bytes.Equal(c.unsaltedContext(), join("unsaltedContext", v)) {
		t.Error("the context before salts is not the model's")
	}
	priv, err := secrets.AdminRecipient(alice.Seed())
	if err != nil {
		t.Fatal(err)
	}
	key, err := secrets.OpenKey(c.context(), alice.Public(), priv, c.Readers[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := openBody(key, c.context(), c.Body)
	if err != nil {
		t.Fatal(err)
	}
	record, err := aum.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plaintext, join("plaintext", map[string][]byte{"salt": salt[:], "record": record})) {
		t.Error("a change's sealed body is not the model's")
	}

	unsigned := *c
	unsigned.Sig, unsigned.PQ, unsigned.PQ87 = types.Sig{}, nil, nil
	body, err := encMode.Marshal(&unsigned)
	if err != nil {
		t.Fatal(err)
	}
	if signed := sha256.Sum256(join("signed", map[string][]byte{"change": body})); !bytes.Equal(c.signed(), signed[:]) {
		t.Error("a change is signed over other bytes than the model's")
	}
}
