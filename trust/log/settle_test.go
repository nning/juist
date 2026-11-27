package log

import (
	"errors"
	"slices"
	"testing"

	"github.com/nning/juist/types"
)

// signedBy builds a record with build on s and signs it with keys.
func (h *harness) signedBy(s *State, keys []types.PrivateIdentity, build func(*Builder) (types.AUM, error)) types.AUM {
	h.t.Helper()
	aum, err := build(NewBuilder(s))
	if err != nil {
		h.t.Fatal(err)
	}
	for _, k := range keys {
		if err := aum.Sign(k); err != nil {
			h.t.Fatal(err)
		}
	}
	return aum
}

// lostPair builds two non-revoking siblings on the head and returns them as
// the winner and the loser fork choice makes of them.
func (h *harness) lostPair(a, b func(*Builder) (types.AUM, error)) (win, lose types.AUM) {
	h.t.Helper()
	at := h.auth.State()
	x := h.signedBy(at, h.admins[:h.quorum], a)
	y := h.signedBy(at, h.admins[:h.quorum], b)
	if y.SigHash().Compare(x.SigHash()) < 0 {
		x, y = y, x
	}
	if err := h.auth.Inform(x, y); err != nil {
		h.t.Fatal(err)
	}
	if h.auth.Head() != x.Hash() {
		h.t.Fatal("the lower SigHash did not win")
	}
	return x, y
}

func (h *harness) inform(build func(*Builder) (types.AUM, error)) types.AUM {
	h.t.Helper()
	aum := h.signedBy(h.auth.State(), h.admins[:h.quorum], build)
	if err := h.auth.Inform(aum); err != nil {
		h.t.Fatal(err)
	}
	return aum
}

func (h *harness) settled(lost types.AUM) {
	h.t.Helper()
	if a := h.auth.Alarm(); a != nil {
		h.t.Fatalf("alarm: %v", a)
	}
	for _, o := range h.auth.Orphans() {
		if len(o.Unrevoked) > 0 {
			h.t.Fatalf("a revocation is named to be redone: %v", o.Unrevoked)
		}
		if !slices.Contains(o.Settled, lost.Hash()) {
			h.t.Fatalf("the change redone is not settled: %+v", o)
		}
	}
}

func TestARedoneAdmissionSettles(t *testing.T) {
	h := newHarness(t, 1, 1)
	y, z := h.newNode("y"), h.newNode("z")
	_, lost := h.lostPair(
		func(b *Builder) (types.AUM, error) { return b.AddNode(y, h.sealer()) },
		func(b *Builder) (types.AUM, error) { return b.AddNode(z, h.sealer()) })
	n := *lost.Node
	h.inform(func(b *Builder) (types.AUM, error) {
		if n.Identity == y.Identity {
			return b.AddNode(y, h.sealer())
		}
		return b.AddNode(z, h.sealer())
	})
	h.settled(lost)
}

func TestARedoneChangeStaysSettledPastItsSubjectsRemoval(t *testing.T) {
	h := newHarness(t, 1, 1)
	y := h.addNode("y")
	_, lost := h.lostPair(
		func(b *Builder) (types.AUM, error) { return b.SetNodeNames(y.Identity, []string{"one.example.org"}) },
		func(b *Builder) (types.AUM, error) { return b.SetNodeNames(y.Identity, []string{"two.example.org"}) })
	h.inform(func(b *Builder) (types.AUM, error) { return b.SetNodeNames(y.Identity, lost.Names.Names) })
	h.settled(lost)
	h.removeNode(y.Identity)
	h.settled(lost)
}

func TestALostChangeIsJudgedBesideTheChangeItLostTo(t *testing.T) {
	h := newHarness(t, 1, 1)
	y := h.addNode("y")
	h.lostPair(
		func(b *Builder) (types.AUM, error) { return b.SetNodeNames(y.Identity, []string{"one.example.org"}) },
		func(b *Builder) (types.AUM, error) { return b.SetNodeNames(y.Identity, []string{"two.example.org"}) })
	h.removeNode(y.Identity)
	if a := h.auth.Alarm(); a != nil {
		t.Fatalf("a lost change never redone alarms once its subject is removed later: %v", a)
	}
}

func TestARedoneRevocationStaysSettled(t *testing.T) {
	h := newHarness(t, 1, 1)
	x, y := h.addNode("x"), h.addNode("y")
	at := h.auth.State()
	rx := h.signedBy(at, h.admins, func(b *Builder) (types.AUM, error) { return b.RemoveNode(x.Identity, h.sealer()) })
	ry := h.signedBy(at, h.admins, func(b *Builder) (types.AUM, error) { return b.RemoveNode(y.Identity, h.sealer()) })
	if err := h.auth.Inform(rx, ry); err != nil {
		t.Fatal(err)
	}
	lost, again := ry, y
	if h.auth.Head() == ry.Hash() {
		lost, again = rx, x
	}
	h.removeNode(again.Identity)
	h.settled(lost)
	h.inform(func(b *Builder) (types.AUM, error) { return b.AddNode(again, h.sealer()) })
	h.settled(lost)
}

// A key a raised quorum strips signs a revocation beside the raise and draws
// it until it sorts lower: the raise still holds (models/log/LogForgeRaise.cfg).
func TestARaiseHoldsAgainstTheKeysItStrips(t *testing.T) {
	h := newHarness(t, 3, 1)
	victim := h.addNode("victim")
	at := h.auth.State()
	raise := h.signedBy(at, h.admins[:2], func(b *Builder) (types.AUM, error) { return b.SetQuorum(2) })
	var ground types.AUM
	for {
		ground = h.signedBy(at, h.admins[2:], func(b *Builder) (types.AUM, error) { return b.RemoveNode(victim.Identity, h.sealer()) })
		if ground.SigHash().Compare(raise.SigHash()) < 0 {
			break
		}
	}
	if err := h.auth.Inform(raise, ground); err != nil {
		t.Fatal(err)
	}
	if h.auth.Head() != raise.Hash() || h.auth.State().Quorum() != 2 {
		t.Fatal("a key the raise stripped undid it")
	}
	for _, o := range h.auth.Orphans() {
		if len(o.Unrevoked) > 0 {
			t.Fatal("the stripped key's revocation is named to be redone")
		}
	}
}

// A holder given fewer votes: its keys cannot undo that beside it.
func TestFewerVotesHoldAgainstTheHolder(t *testing.T) {
	h := newHarnessWith(t, 3, 2, func(s *types.Snapshot) {
		s.Admins[0].Holder, s.Admins[0].Votes = "ann", 2
	})
	victim := h.addNode("victim")
	at := h.auth.State()
	i := slices.IndexFunc(h.admins, func(k types.PrivateIdentity) bool {
		a, _ := at.Admin(k.Public())
		return a.Holder == "ann"
	})
	ann := h.admins[i]
	others := slices.Delete(slices.Clone(h.admins), i, i+1)
	fewer := h.signedBy(at, others, func(b *Builder) (types.AUM, error) {
		return b.SetHolder(types.HolderPolicy{Name: "ann", Votes: 1, Needed: 1})
	})
	var ground types.AUM
	for {
		ground = h.signedBy(at, []types.PrivateIdentity{ann}, func(b *Builder) (types.AUM, error) {
			return b.RemoveNode(victim.Identity, h.sealer())
		})
		if ground.SigHash().Compare(fewer.SigHash()) < 0 {
			break
		}
	}
	if err := h.auth.Inform(fewer, ground); err != nil {
		t.Fatal(err)
	}
	if h.auth.Head() != fewer.Hash() {
		t.Fatal("a holder undid the change that gave it fewer votes")
	}
}

// A removed key's revocation beside its removal loses, and is not named to be
// redone.
func TestARemovedKeysRevocationIsNotNamedToBeRedone(t *testing.T) {
	h := newHarness(t, 3, 1)
	victim := h.addNode("victim")
	at := h.auth.State()
	removal := h.signedBy(at, h.admins[:1], func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(h.admins[2].Public()) })
	beside := h.signedBy(at, h.admins[2:], func(b *Builder) (types.AUM, error) { return b.RemoveNode(victim.Identity, h.sealer()) })
	if err := h.auth.Inform(removal, beside); err != nil {
		t.Fatal(err)
	}
	if h.auth.Head() != removal.Hash() {
		t.Fatal("a removed key undid its removal")
	}
	if a := h.auth.Alarm(); a != nil {
		t.Fatal(a)
	}
	for _, o := range h.auth.Orphans() {
		if len(o.Unrevoked) > 0 {
			t.Fatal("a removed key's revocation is named to be redone")
		}
	}
}

// A change released below two checkpoints in a row, where devices may have
// compacted past its parent, loses to them: a device that did not compact
// holds the head one that did holds (models/log/LogCompactAgreement.cfg).
func TestAChangeReleasedBelowACompactionLoses(t *testing.T) {
	h := newHarness(t, 1, 1)
	victim := h.addNode("victim")
	late := h.signedBy(h.auth.State(), h.admins, func(b *Builder) (types.AUM, error) { return b.RemoveNode(victim.Identity, h.sealer()) })
	h.addNode("a")
	h.checkpoint()
	h.addNode("b")
	h.checkpoint()
	compacted := h.fork()
	if _, err := compacted.Compact(); err != nil {
		t.Fatal(err)
	}
	if err := compacted.Inform(late); err == nil {
		t.Fatal("a compacted log took a record below its anchor")
	}
	if err := h.auth.Inform(late); err != nil {
		t.Fatal(err)
	}
	if h.auth.Head() != compacted.Head() {
		t.Fatal("a log that did not compact follows a change released below the checkpoints the other compacted to")
	}
	unrevoked := 0
	for _, o := range h.auth.Orphans() {
		unrevoked += len(o.Unrevoked)
	}
	if unrevoked != 1 {
		t.Fatal("the removal released late is not named to be redone")
	}
}

// An upgrade past this build that lost fork choice is taken in as lost, and
// what hangs from it is dropped unread, as past one that won.
func TestALostUpgradePastThisBuildIsTakenIn(t *testing.T) {
	h := newHarness(t, 1, 1)
	up := h.handAssembledSchemaUpgrade(types.CurrentSchema + 1)
	var add types.AUM
	for {
		add = h.signedBy(h.auth.State(), h.admins, func(b *Builder) (types.AUM, error) { return b.AddNode(h.newNode("a"), h.sealer()) })
		if add.SigHash().Compare(up.SigHash()) < 0 {
			break
		}
	}
	upHash := up.Hash()
	v := types.CurrentSchema + 2
	past := types.AUM{Kind: types.KindSchemaUpgrade, Prev: &upHash, Schema: &v}
	h.signQuorum(&past)
	if err := h.auth.Inform(add, up, past); err != nil {
		t.Fatal(err)
	}
	if h.auth.Head() != add.Hash() || h.auth.Alarm() != nil {
		t.Fatalf("head %v, alarm %v", h.auth.Head(), h.auth.Alarm())
	}
}

// Records nobody signed, hung below a lost upgrade past this build, steer
// nothing: they are not read, and a removal stays in effect.
func TestForgedRecordsBelowALostUpgradeMoveNothing(t *testing.T) {
	for _, forge := range []string{"checkpoints", "removal"} {
		h := newHarness(t, 2, 1)
		v := h.addNode("v")
		at := h.auth.State()
		a := h.signedBy(at, h.admins[:1], func(b *Builder) (types.AUM, error) { return b.RemoveNode(v.Identity, h.sealer()) })
		up := h.handAssembledSchemaUpgrade(types.CurrentSchema + 1)
		if err := h.auth.Inform(a, up); err != nil || h.auth.Head() != a.Hash() {
			t.Fatal(err)
		}
		k, err := types.GenerateIdentity()
		if err != nil {
			t.Fatal(err)
		}
		uh := up.Hash()
		var forged []types.AUM
		switch forge {
		case "checkpoints":
			c1, _ := NewBuilder(at).Checkpoint()
			c1.Prev = &uh
			_ = c1.Sign(k)
			c1h := c1.Hash()
			c2, _ := NewBuilder(at).Checkpoint()
			c2.Prev = &c1h
			_ = c2.Sign(k)
			forged = []types.AUM{c1, c2}
		case "removal":
			r, _ := NewBuilder(at).RemoveAdminKey(h.admins[0].Public())
			r.Prev = &uh
			_ = r.Sign(k)
			forged = []types.AUM{r}
		}
		_ = h.auth.Inform(forged...)
		st, err := h.auth.TrustedState()
		if err != nil || st.IsMember(v.Identity) || h.auth.Head() != a.Hash() {
			t.Fatalf("%s: unsigned records below a lost upgrade undid a removal (err %v)", forge, err)
		}
	}
}

// A batch hanging from what this log lacks is refused, a lost upgrade past
// this build stored or not.
func TestARecordWithAnUnknownParentIsRefusedBesideALostUpgrade(t *testing.T) {
	h := newHarness(t, 1, 1)
	at := h.auth.State()
	var add types.AUM
	up := h.handAssembledSchemaUpgrade(types.CurrentSchema + 1)
	for {
		add = h.signedBy(at, h.admins, func(b *Builder) (types.AUM, error) { return b.AddNode(h.newNode("a"), h.sealer()) })
		if add.SigHash().Compare(up.SigHash()) < 0 {
			break
		}
	}
	if err := h.auth.Inform(add, up); err != nil {
		t.Fatal(err)
	}
	stray := h.signedBy(at, h.admins, func(b *Builder) (types.AUM, error) { return b.AddNode(h.newNode("b"), h.sealer()) })
	unknown := types.Hash{7}
	stray.Prev = &unknown
	stray.Signatures = nil
	h.signQuorum(&stray)
	var rej *RejectError
	if err := h.auth.Inform(stray); !errors.As(err, &rej) || rej.Rule != RuleParent {
		t.Fatalf("a record with an unknown parent: %v", err)
	}
}

// Two admissions of one device at once that grant it differently disagree:
// the one that lost is not settled by the other's keys alone.
func TestAdmissionsGrantingDifferentlyAlarm(t *testing.T) {
	h := newHarness(t, 1, 1)
	n := h.newNode("y")
	exit := n
	exit.Name = "y-exit"
	at := h.auth.State()
	a := h.signedBy(at, h.admins, func(b *Builder) (types.AUM, error) { return b.AddNode(n, h.sealer()) })
	b := h.signedBy(at, h.admins, func(b *Builder) (types.AUM, error) { return b.AddNode(exit, h.sealer()) })
	if err := h.auth.Inform(a, b); err != nil {
		t.Fatal(err)
	}
	if h.auth.Alarm() == nil {
		t.Fatal("two admissions naming one device differently raised no alarm")
	}
}

// An upgrade past this build counts by its own signatures, though what hangs
// below it does not: a removed key cannot undo its removal with one.
func TestARemovedKeysUpgradeDoesNotUndoItsRemoval(t *testing.T) {
	h := newHarness(t, 3, 1)
	at := h.auth.State()
	y1 := h.signedBy(at, h.admins[1:2], func(b *Builder) (types.AUM, error) { return b.Checkpoint() })
	if err := h.auth.Inform(y1); err != nil {
		t.Fatal(err)
	}
	y2 := h.signedBy(h.auth.State(), h.admins[1:2], func(b *Builder) (types.AUM, error) {
		return b.RemoveAdminKey(h.admins[0].Public())
	})
	if err := h.auth.Inform(y2); err != nil {
		t.Fatal(err)
	}
	p := *y1.Prev
	var up types.AUM
	for v := types.CurrentSchema + 1; ; v++ {
		up = types.AUM{Kind: types.KindSchemaUpgrade, Prev: &p, Schema: new(v)}
		if err := up.Sign(h.admins[0]); err != nil {
			t.Fatal(err)
		}
		if up.SigHash().Compare(y1.SigHash()) < 0 {
			break
		}
	}
	if err := h.auth.Inform(up); err != nil {
		t.Fatal(err)
	}
	if _, still := h.auth.State().Admin(h.admins[0].Public()); still || h.auth.Head() != y2.Hash() {
		t.Fatal("the removed key's upgrade undid its removal")
	}
}
