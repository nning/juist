package log

import (
	"testing"

	"github.com/nning/juist/types"
)

// A log takes the names an earlier build wrote, though the builder writes
// them no more, and still builds a checkpoint of a state holding one.
func TestALogTakesANameAnEarlierBuildWrote(t *testing.T) {
	h := newHarness(t, 1, 1)
	alpha := h.addNode("alpha")
	for _, name := range []string{"caf\u00ade", "tablet\u3000", "a\u2060b"} {
		aum := h.signed(types.AUM{Kind: types.KindRenameNode, Subject: &alpha.Identity, NodeName: &name})
		b, err := aum.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := types.DecodeAUM(b); err != nil {
			t.Errorf("a rename to %+q does not decode: %v", name, err)
		}
		if err := h.auth.Inform(aum); err != nil {
			t.Errorf("a rename to %+q: %v", name, err)
		}
	}
	if _, err := h.auth.Builder().Checkpoint(); err != nil {
		t.Errorf("a checkpoint of a state holding such a name: %v", err)
	}
}

// The builder writes no name ipc's printable would change, no encryption key
// nothing can be sealed to, and no test of a member by an exit node: the log
// takes them from earlier builds alone.
func TestTheBuilderWritesNoRecordAnEarlierBuildAloneWould(t *testing.T) {
	h := newHarness(t, 1, 1)
	alpha, bravo := h.addNode("alpha"), h.addNode("bravo")
	// Sealed to the members' keys as they are, as a rotation's approver does.
	stale := func(epoch uint64, suite types.EpochSuite, _ []types.NodeRecord) (*types.EpochRecord, error) {
		return h.sealer()(epoch, suite, h.auth.State().Nodes())
	}
	var badMLKEM types.MLKEMKey
	for i := range badMLKEM {
		badMLKEM[i] = 0xff
	}
	admin, err := types.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	key := types.AdminKey{Public: admin.Public(), Votes: 1, Name: "x\u00ady",
		Signing: new(admin.SigningKey87()), Endorsement: admin.Endorsement(types.CurrentSchema)}
	b := h.auth.Builder()
	for what, build := range map[string]func() (types.AUM, error){
		"a member named so": func() (types.AUM, error) { return b.AddNode(h.newNode("caf\u00ade"), h.sealer()) },
		"a rename":          func() (types.AUM, error) { return b.RenameNode(alpha.Identity, "tablet\u3000") },
		"a network renamed": func() (types.AUM, error) { return b.RenameNetwork("home\u2060") },
		"an admin key":      func() (types.AUM, error) { return b.AddAdminKey(key) },
		"a holder": func() (types.AUM, error) {
			held := key
			held.Name, held.Holder = "laptop", "\u00a0x"
			return b.AddAdminKey(held)
		},
		"a small-order X25519 key": func() (types.AUM, error) {
			return b.RotateNodeKey(alpha.Identity, types.NodeKeys{WireGuard: alpha.WireGuard, X25519: types.X25519Key{1},
				MLKEM: alpha.MLKEM, Hybrid: alpha.Hybrid}, stale)
		},
		"an ML-KEM key no encapsulation key": func() (types.AUM, error) {
			return b.RotateNodeKey(alpha.Identity, types.NodeKeys{WireGuard: alpha.WireGuard, X25519: alpha.X25519,
				MLKEM: badMLKEM, Hybrid: alpha.Hybrid}, stale)
		},
		"an admin's encryption key": func() (types.AUM, error) {
			return b.SetAdminRecipient(h.admins[0].Public(), types.RecipientKey{X25519: types.X25519Key{1}, MLKEM: alpha.MLKEM, Hybrid: alpha.Hybrid})
		},
		"a test of a member by an exit node": func() (types.AUM, error) {
			return b.SetPolicy(&types.Policy{Tests: []types.PolicyTest{{From: alpha.Identity,
				To: types.PolicyRefs{Nodes: []types.Identity{bravo.Identity}, ViaNodes: []types.Identity{alpha.Identity}}}}})
		},
	} {
		if _, err := build(); err == nil {
			t.Errorf("the builder wrote %s", what)
		}
	}
	if _, err := Genesis("home\u00ad", 1, h.adminKeys(), h.commitments(), nil, h.sealer()); err == nil {
		t.Error("the builder wrote a genesis of a network named so")
	}
}
