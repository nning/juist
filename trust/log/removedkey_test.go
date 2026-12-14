package log

import (
	"testing"

	"github.com/nning/juist/types"
)

// A removed key, a quorum alone at the fork, takes no chain back by removing
// its remover and then itself, by its own hand or a new key's: the fork
// alarms, and nothing its branch signs clears that.
func TestARemovedKeyCannotTakeTheChainBack(t *testing.T) {
	for _, own := range []bool{true, false} {
		name := "removed by a key it added"
		if own {
			name = "removed by its own hand"
		}
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, 2, 1)
			honest, mallory := h.admins[0], h.admins[1]
			victim := h.addNode("victim")
			evil := h.fork()
			at := h.auth.State()

			removal := h.signedBy(at, []types.PrivateIdentity{honest}, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(mallory.Public()) })
			if err := h.auth.Inform(removal); err != nil {
				t.Fatal(err)
			}
			h.addNode("later1")
			h.addNode("later2")
			if _, err := h.auth.TrustedState(); err != nil {
				t.Fatal(err)
			}

			var branch []types.AUM
			step := func(key types.PrivateIdentity, build func(*Builder) (types.AUM, error)) {
				t.Helper()
				a := h.signedBy(evil.State(), []types.PrivateIdentity{key}, build)
				if err := evil.Inform(a); err != nil {
					t.Fatal(err)
				}
				branch = append(branch, a)
			}
			// Drawn until fork choice ranks it first.
			for {
				root := h.signedBy(at, []types.PrivateIdentity{mallory}, func(b *Builder) (types.AUM, error) { return b.RemoveNode(victim.Identity, h.sealer()) })
				if root.SigHash().Compare(removal.SigHash()) < 0 {
					if err := evil.Inform(root); err != nil {
						t.Fatal(err)
					}
					branch = append(branch, root)
					break
				}
			}
			step(mallory, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(honest.Public()) })
			m2, err := types.GenerateIdentity()
			if err != nil {
				t.Fatal(err)
			}
			step(mallory, func(b *Builder) (types.AUM, error) {
				return b.AddAdminKey(types.AdminKey{Public: m2.Public(), Votes: 1, Name: "m2", Signing: new(m2.SigningKey87()), Endorsement: m2.Endorsement(types.CurrentSchema)})
			})
			remover := m2
			if own {
				remover = mallory
			}
			step(remover, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(mallory.Public()) })
			for evil.State().Epoch() <= h.auth.State().Epoch() {
				step(m2, func(b *Builder) (types.AUM, error) { return b.EpochBump(h.sealer()) })
			}
			intruder := h.newNode("intruder")
			step(m2, func(b *Builder) (types.AUM, error) { return b.AddNode(intruder, h.sealer()) })

			if err := h.auth.Inform(branch...); err != nil {
				t.Fatal(err)
			}
			if st, err := h.auth.TrustedState(); err == nil {
				_, honestStays := st.Admin(honest.Public())
				_, m2In := st.Admin(m2.Public())
				t.Fatalf("alarm=%v rollback=%v; trusted state: honest admin=%v, the removed key's new key admin=%v, intruder member=%v",
					h.auth.Alarm(), h.auth.Rollback(), honestStays, m2In, st.IsMember(intruder.Identity))
			}
			if h.auth.Alarm() == nil {
				t.Fatal("no fork alarm")
			}
			if _, err := h.auth.Compact(); err == nil {
				t.Error("compacted under the alarm")
			}
		})
	}
}

// A change a removed key signs beside its removal, withdrawing nothing, is
// lost and raises no alarm, though the chain cannot take it.
func TestARemovedKeysChangeRaisesNoAlarm(t *testing.T) {
	h := newHarness(t, 2, 1)
	honest, mallory := h.admins[0], h.admins[1]
	at := h.auth.State()
	removal := h.signedBy(at, []types.PrivateIdentity{honest}, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(mallory.Public()) })
	if err := h.auth.Inform(removal); err != nil {
		t.Fatal(err)
	}
	h.addNode("later")
	n := h.newNode("x")
	beside := h.signedBy(at, []types.PrivateIdentity{mallory}, func(b *Builder) (types.AUM, error) {
		return b.SetAdminRecipient(mallory.Public(), types.RecipientKey{X25519: n.X25519, MLKEM: n.MLKEM, Hybrid: n.Hybrid})
	})
	if err := h.auth.Inform(beside); err != nil {
		t.Fatal(err)
	}
	if _, still := h.auth.State().Admin(mallory.Public()); still {
		t.Fatal("the removal is undone")
	}
	if a := h.auth.Alarm(); a != nil {
		t.Errorf("a removed key's change beside its removal stops the network: %v", a)
	}
	if _, err := h.auth.TrustedState(); err != nil {
		t.Error(err)
	}
}

// So with one signed before the removal's parent, against a change the chain
// made beside it.
func TestARemovedKeysEarlierChangeRaisesNoAlarm(t *testing.T) {
	h := newHarness(t, 2, 1)
	honest, mallory := h.admins[0], h.admins[1]
	old := h.addNode("old")
	at := h.auth.State()
	h.addNode("taken")
	removal := h.signedBy(h.auth.State(), []types.PrivateIdentity{honest}, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(mallory.Public()) })
	if err := h.auth.Inform(removal); err != nil {
		t.Fatal(err)
	}
	beside := h.signedBy(at, []types.PrivateIdentity{mallory}, func(b *Builder) (types.AUM, error) { return b.RenameNode(old.Identity, "taken") })
	if err := h.auth.Inform(beside); err != nil {
		t.Fatal(err)
	}
	if a := h.auth.Alarm(); a != nil {
		t.Errorf("a removed key's change before its removal stops the network: %v", a)
	}
}
