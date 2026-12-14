package log

import (
	"errors"
	"slices"
	"testing"

	"github.com/nning/juist/types"
)

// checkpoint signs and informs a checkpoint of the current head.
func (h *harness) checkpoint() types.AUM {
	h.t.Helper()
	cp, err := h.auth.Builder().Checkpoint()
	if err != nil {
		h.t.Fatalf("Checkpoint: %v", err)
	}
	h.signQuorum(&cp)
	if err := h.auth.Inform(cp); err != nil {
		h.t.Fatalf("Inform checkpoint: %v", err)
	}
	return cp
}

// A checkpoint drafted beside a concurrent change that wins fork choice
// states a state no chain reaches any more; it has nothing to reissue, and
// raises no alarm.
func TestALostCheckpointRaisesNoAlarm(t *testing.T) {
	h := newHarness(t, 1, 1)
	alpha := h.addNode("alpha")
	h.addNode("bravo")
	cp, err := h.auth.Builder().Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	h.signQuorum(&cp)
	removal, err := h.auth.Builder().RemoveNode(alpha.Identity, h.sealer())
	if err != nil {
		t.Fatal(err)
	}
	h.signQuorum(&removal)
	if err := h.auth.Inform(cp, removal); err != nil {
		t.Fatalf("Inform: %v", err)
	}
	if h.auth.Head() != removal.Hash() {
		t.Fatal("the checkpoint won over a removal")
	}
	if a := h.auth.Alarm(); a != nil {
		t.Fatalf("a lost checkpoint raised an alarm: %v", a)
	}
	if _, err := h.auth.TrustedState(); err != nil {
		t.Fatalf("a lost checkpoint withheld the state: %v", err)
	}
	orphans := h.auth.Orphans()
	if len(orphans) != 1 || orphans[0].Root != cp.Hash() || orphans[0].Conflict != "" {
		t.Fatalf("orphans %+v, want the checkpoint alone and no conflict", orphans)
	}
}

// A device whose log starts below what its peers keep is invited again: the
// chain the invite brings replaces its log, its ratchets kept, and only a
// chain of its network at a later epoch does.
func TestRebaseMovesALogBehindToTheInvitesChain(t *testing.T) {
	h := newHarness(t, 1, 1)
	h.addNode("alpha")
	behind := h.fork()
	h.addNode("bravo")
	cp := h.checkpoint()
	h.addNode("charlie")
	chain, err := h.auth.Chain()
	if err != nil {
		t.Fatal(err)
	}
	var records []types.AUM
	for _, c := range chain[slices.Index(chain, cp.Hash()):] {
		r, err := h.storage.AUM(c)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
	}
	if err := behind.Inform(records...); err == nil {
		t.Fatal("a log behind took a chain that does not descend from its anchor")
	}

	// Nothing older, nothing of another network.
	if err := behind.Rebase(records[:0:0]); err == nil {
		t.Fatal("rebased onto no chain")
	}
	if err := h.auth.Rebase(records); err == nil {
		t.Fatal("rebased onto a chain at no later epoch")
	}
	other := newHarness(t, 1, 1)
	other.addNode("x")
	other.addNode("y")
	ocp := other.checkpoint()
	if err := behind.Rebase([]types.AUM{ocp}); err == nil {
		t.Fatal("rebased onto another network's chain")
	}

	if err := behind.Rebase(records); err != nil {
		t.Fatalf("Rebase: %v", err)
	}
	if behind.Head() != h.auth.Head() || behind.Anchor() != cp.Hash() {
		t.Fatal("the rebased log does not follow the invite's chain")
	}
	reopened, err := Open(behind.storage)
	if err != nil {
		t.Fatalf("Open after Rebase: %v", err)
	}
	if reopened.Head() != h.auth.Head() {
		t.Fatal("the rebase did not survive reopening")
	}
	floor, _ := behind.storage.EpochFloor()
	if floor != h.auth.State().Epoch() {
		t.Fatalf("epoch floor %d after the rebase, want %d", floor, h.auth.State().Epoch())
	}
}

// A disabled network stays so: a rebase does not take a device past it.
func TestRebaseRefusesADisabledLog(t *testing.T) {
	h := newHarness(t, 1, 1)
	h.addNode("alpha")
	behind := h.fork()
	if err := behind.Inform(h.disable(0, behind.State())); err != nil {
		t.Fatal(err)
	}
	h.addNode("bravo")
	cp := h.checkpoint()
	var d *DisabledError
	if err := behind.Rebase([]types.AUM{cp}); !errors.As(err, &d) {
		t.Fatalf("a disabled log rebased: %v", err)
	}
}

// A rebase takes no chain whose anchor this log's admins did not sign, though
// it claims the network and a later epoch.
func TestRebaseRefusesACheckpointOtherKeysSigned(t *testing.T) {
	h := newHarness(t, 1, 1)
	h.addNode("alpha")
	victim := h.fork()
	other := newHarness(t, 1, 1)
	for _, n := range []string{"x", "y", "z", "w"} {
		other.addNode(n)
	}
	forged, err := other.auth.Builder().Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	g := victim.State().GenesisHash()
	forged.State.GenesisHash = &g
	other.signQuorum(&forged)
	if err := victim.Rebase([]types.AUM{forged}); err == nil {
		t.Fatal("rebased onto a checkpoint other keys signed")
	}
}

// Nor one of another network, though an admin key of this log is one there
// too and signed its anchor (rebase.pv: the anchor names the network).
func TestRebaseRefusesAnotherNetworksChainItsAdminsSigned(t *testing.T) {
	h := newHarness(t, 1, 1)
	h.addNode("alpha")
	victim := h.fork()
	shared := h.admins[0]
	other := newHarnessWith(t, 1, 1, func(s *types.Snapshot) {
		s.Admins = append(s.Admins, types.AdminKey{Public: shared.Public(), Votes: 1, Name: "shared",
			Signing: new(shared.SigningKey87()), Endorsement: shared.Endorsement(types.CurrentSchema)})
		slices.SortFunc(s.Admins, func(a, b types.AdminKey) int { return a.Public.Compare(b.Public) })
	})
	for _, n := range []string{"x", "y", "z", "w"} {
		other.addNode(n)
	}
	cp, err := other.auth.Builder().Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.Sign(shared); err != nil {
		t.Fatal(err)
	}
	if err := victim.Rebase([]types.AUM{cp}); err == nil {
		t.Fatal("rebased onto another network's chain its own admin signed")
	}
}

// compact informs a checkpoint, then another, and compacts: the anchor moves
// to the first.
func (h *harness) compact() types.AUM {
	h.t.Helper()
	first := h.checkpoint()
	h.addNode("filler")
	h.checkpoint()
	if _, err := h.auth.Compact(); err != nil || h.auth.Anchor() != first.Hash() {
		h.t.Fatalf("compacting: %v", err)
	}
	return first
}

// The anchor stays a checkpoint behind the newest, so a removal drafted beside
// the newest is decided on a device that compacted as on one that did not.
func TestACompactedDeviceTakesARevocationBesideTheNewestCheckpoint(t *testing.T) {
	h := newHarness(t, 1, 1)
	victim := h.addNode("victim")
	h.checkpoint()
	h.addNode("other")
	at := h.auth.State()
	newest := h.checkpoint()
	compacted, behind := h.fork(), h.fork()
	if _, err := compacted.Compact(); err != nil || compacted.Anchor() == newest.Hash() {
		t.Fatalf("compacting: %v", err)
	}
	removal, err := NewBuilder(at).RemoveNode(victim.Identity, h.sealer())
	if err != nil {
		t.Fatal(err)
	}
	h.signQuorum(&removal)
	for _, n := range []*Authority{compacted, behind} {
		if err := n.Inform(removal); err != nil {
			t.Fatalf("the removal was refused: %v", err)
		}
		st, err := n.TrustedState()
		if err != nil || st.IsMember(victim.Identity) || n.Head() != removal.Hash() {
			t.Fatalf("the removal is not in effect: %v", err)
		}
	}
}

// A record hanging below the anchor is refused, a settled orphan offered
// again included, and raises no alarm.
func TestARecordBelowTheAnchorIsRefused(t *testing.T) {
	h := newHarness(t, 1, 1)
	alpha := h.addNode("alpha")
	beta := h.addNode("beta")
	routes := func() types.AUM {
		g, err := h.auth.Builder().SetNodeRoutes(alpha.Identity, []types.Role{types.RoleRelayCapable}, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.signQuorum(&g)
		return g
	}
	grant := routes()
	h.removeNode(beta.Identity)
	if err := h.auth.Inform(grant); err != nil {
		t.Fatal(err)
	}
	if err := h.auth.Inform(routes()); err != nil {
		t.Fatal(err)
	}
	anchor := h.compact()
	h.removeNode(alpha.Identity)
	var r *RejectError
	if err := h.auth.Inform(grant); !errors.As(err, &r) || r.Rule != RuleParent {
		t.Fatalf("a settled orphan offered again: %v", err)
	}
	if _, err := h.auth.TrustedState(); err != nil || h.auth.Anchor() != anchor.Hash() {
		t.Fatalf("a record below the anchor moved it or alarmed: %v", err)
	}
}

// The chain kept below the anchor ends at the previous anchor, whichever of
// its copies the chain runs through.
func TestTheChainKeptBelowEndsAtACopyOfThePreviousAnchor(t *testing.T) {
	h := newHarness(t, 3, 1)
	h.addNode("a")
	h.checkpoint()
	b := h.addNode("b")
	cp, err := h.auth.Builder().Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	low, high := cp.Clone(), cp.Clone()
	if err := low.Sign(h.admins[1]); err != nil {
		t.Fatal(err)
	}
	if err := high.Sign(h.admins[2]); err != nil {
		t.Fatal(err)
	}
	if low.Hash().Compare(high.Hash()) > 0 {
		low, high = high, low
	}
	if err := h.auth.Inform(*high); err != nil {
		t.Fatal(err)
	}
	at := h.auth.State().at(low.Hash())
	h.addNode("c")
	h.checkpoint()
	if _, err := h.auth.Compact(); err != nil || h.auth.Anchor() != high.Hash() {
		t.Fatalf("compacting to one copy: %v", err)
	}
	// A removal on the other copy wins, so the chain runs through it.
	removal, err := NewBuilder(at).RemoveNode(b.Identity, h.sealer())
	if err != nil {
		t.Fatal(err)
	}
	h.signQuorum(&removal)
	if err := h.auth.Inform(*low, removal); err != nil || h.auth.Head() != removal.Hash() {
		t.Fatalf("the removal on the other copy: %v", err)
	}
	h.addNode("d")
	h.checkpoint()
	h.addNode("e")
	h.checkpoint()
	if _, err := h.auth.Compact(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.storage.AUM(h.auth.State().GenesisHash()); !errors.Is(err, ErrNotFound) {
		t.Fatal("the genesis outlived a compaction past the anchor before it")
	}
}

// Checkpoints are cheap to a quorum at the point it forks from: two minted
// by a key a raised quorum left without one do not undo the raise, nor
// anything after it. No count of checkpoints may outrank a revocation.
func TestMintedCheckpointsDoNotUndoARevocation(t *testing.T) {
	h := newHarness(t, 2, 1)
	at := h.auth.State()
	raise, err := NewBuilder(at).SetQuorum(2)
	if err != nil {
		t.Fatal(err)
	}
	if err := raise.Sign(h.admins[0]); err != nil {
		t.Fatal(err)
	}
	if err := h.auth.Inform(raise); err != nil {
		t.Fatal(err)
	}
	h.quorum = 2
	h.addNode("alpha")
	h.checkpoint()
	head := h.auth.Head()

	cp1, err := NewBuilder(at).Checkpoint()
	if err == nil {
		err = cp1.Sign(h.admins[1])
	}
	if err != nil {
		t.Fatal(err)
	}
	st, err := at.apply(&cp1, cp1.Hash(), applyChain)
	if err != nil {
		t.Fatal(err)
	}
	cp2, err := NewBuilder(st).Checkpoint()
	if err == nil {
		err = cp2.Sign(h.admins[1])
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := h.auth.Inform(cp1, cp2); err != nil {
		t.Fatal(err)
	}
	if h.auth.Head() != head || h.auth.State().Quorum() != 2 {
		t.Fatal("two minted checkpoints undid a raised quorum")
	}
}

// removedKeysFork returns a log that compacted rounds times past the removal
// of its second admin key, and that key's chain from the genesis: the records
// up to its removal, then its own, past the log's epoch. With removeHonest
// the fork removes the first admin key.
func removedKeysFork(t *testing.T, rounds int, removeHonest bool) (*harness, []types.AUM) {
	t.Helper()
	h := newHarness(t, 2, 1)
	honest, removed := h.admins[0], h.admins[1]
	h.addNode("guest")
	admitted, err := h.auth.Chain()
	if err != nil {
		t.Fatal(err)
	}
	var fork []types.AUM
	for _, c := range admitted {
		r, err := h.storage.AUM(c)
		if err != nil {
			t.Fatal(err)
		}
		fork = append(fork, r)
	}
	removal, err := h.auth.Builder().RemoveAdminKey(removed.Public())
	if err != nil {
		t.Fatal(err)
	}
	h.signQuorum(&removal)
	if err := h.auth.Inform(removal); err != nil {
		t.Fatal(err)
	}
	for range rounds {
		h.compact()
	}

	evil, err := FromRecords(NewMemStorage(), fork)
	if err != nil {
		t.Fatal(err)
	}
	add := func(build func(*Builder) (types.AUM, error)) {
		t.Helper()
		r, err := build(evil.Builder())
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Sign(removed); err != nil {
			t.Fatal(err)
		}
		if err := evil.Inform(r); err != nil {
			t.Fatal(err)
		}
		fork = append(fork, r)
	}
	if removeHonest {
		add(func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(honest.Public()) })
	}
	add(func(b *Builder) (types.AUM, error) { return b.AddNode(h.newNode("rogue"), h.sealer()) })
	for evil.State().Epoch() <= h.auth.State().Epoch() {
		add(func(b *Builder) (types.AUM, error) { return b.EpochBump(h.sealer()) })
	}
	return h, fork
}

// mustNotRebase holds that the log refuses fork and stays as it is.
func mustNotRebase(t *testing.T, h *harness, fork []types.AUM) {
	t.Helper()
	anchor, head := h.auth.Anchor(), h.auth.Head()
	var r *RejectError
	if err := h.auth.Inform(fork...); !errors.As(err, &r) || r.Rule != RuleParent {
		t.Fatalf("Inform of a chain from below the anchor: %v", err)
	}
	err := h.auth.Rebase(fork)
	_, trusted := h.auth.TrustedState()
	_, isAdmin := h.auth.State().Admin(h.admins[1].Public())
	if err == nil || trusted != nil || isAdmin || h.auth.Anchor() != anchor || h.auth.Head() != head {
		t.Fatalf("Rebase onto the removed key's fork: %v; trusted state: %v, the removed key an admin: %v, "+
			"anchor moved: %v, head moved: %v", err, trusted, isAdmin, h.auth.Anchor() != anchor, h.auth.Head() != head)
	}
}

// An admin key the log removed makes no chain the log rebases onto, from the
// genesis the admin in office signed, whatever the log has compacted.
func TestRebaseRefusesARemovedAdminKeysFork(t *testing.T) {
	for _, rounds := range []int{2, 3, 1} {
		h, fork := removedKeysFork(t, rounds, true)
		mustNotRebase(t, h, fork)
	}
}

// Nor past a head an admin in office once admitted the device at, the fork
// leaving that admin in so that its old admission still verifies.
func TestRebaseRefusesAForkPastAnOldAdmittedHead(t *testing.T) {
	for _, rounds := range []int{2, 1} {
		h, fork := removedKeysFork(t, rounds, false)
		mustNotRebase(t, h, fork)
	}
}

// Nor from a checkpoint an admin in office signed beside the removal, on a
// log that had not heard of it, at a later epoch: removing an admin key
// moves no epoch.
func TestRebaseRefusesARemovedAdminKeysForkOfAConcurrentCheckpoint(t *testing.T) {
	h := newHarness(t, 3, 1)
	honest, removed, other := h.admins[0], h.admins[1], h.admins[2]
	alpha := h.addNode("alpha")
	h.addNode("bravo")
	signed := func(on *Authority, key types.PrivateIdentity, build func(*Builder) (types.AUM, error)) types.AUM {
		t.Helper()
		r, err := build(on.Builder())
		if err == nil {
			err = r.Sign(key)
		}
		if err == nil {
			err = on.Inform(r)
		}
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	aside := h.fork()
	signed(aside, honest, func(b *Builder) (types.AUM, error) { return b.RemoveNode(alpha.Identity, h.sealer()) })
	cp := signed(aside, honest, func(b *Builder) (types.AUM, error) { return b.Checkpoint() })
	signed(h.auth, other, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(removed.Public()) })

	evil, err := FromRecords(NewMemStorage(), []types.AUM{cp})
	if err != nil {
		t.Fatal(err)
	}
	fork := []types.AUM{cp}
	for _, build := range []func(*Builder) (types.AUM, error){
		func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(honest.Public()) },
		func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(other.Public()) },
		func(b *Builder) (types.AUM, error) { return b.AddNode(h.newNode("rogue"), h.sealer()) },
	} {
		fork = append(fork, signed(evil, removed, build))
	}
	mustNotRebase(t, h, fork)
}

// What the dropped part added to the admins' votes a rebase does not take
// either: the log cannot tell a key added there from one it removed.
func TestRebaseRefusesAnAnchorWithVotesTheLogDoesNotHold(t *testing.T) {
	for what, change := range map[string]func(*Builder) (types.AUM, error){
		"a lower quorum": func(b *Builder) (types.AUM, error) { return b.SetQuorum(1) },
		"another admin key": func(b *Builder) (types.AUM, error) {
			id, err := types.GenerateIdentity()
			if err != nil {
				return types.AUM{}, err
			}
			return b.AddAdminKey(types.AdminKey{Public: id.Public(), Votes: 1, Name: "new",
				Signing: new(id.SigningKey87()), Endorsement: id.Endorsement(types.CurrentSchema)})
		},
	} {
		h := newHarness(t, 2, 2)
		h.addNode("alpha")
		behind := h.fork()
		r, err := change(h.auth.Builder())
		if err != nil {
			t.Fatal(err)
		}
		h.signQuorum(&r)
		if err := h.auth.Inform(r); err != nil {
			t.Fatal(err)
		}
		h.addNode("bravo")
		if err := behind.Rebase([]types.AUM{h.checkpoint()}); err == nil {
			t.Fatalf("rebased onto an anchor with %s", what)
		}
	}
}

func informed(t *testing.T, on *Authority, key types.PrivateIdentity, build func(*Builder) (types.AUM, error)) types.AUM {
	t.Helper()
	r, err := build(on.Builder())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Sign(key); err != nil {
		t.Fatal(err)
	}
	if err := on.Inform(r); err != nil {
		t.Fatal(err)
	}
	return r
}

// A removed key that forks below its removal can grind its branch to be
// the one a fork alarm shows, then offer a checkpoint of it.
func TestRebaseRefusesUnderAForkAlarm(t *testing.T) {
	for try := 0; try < 12; try++ {
		h := newHarness(t, 3, 1)
		a, x, c := h.admins[0], h.admins[1], h.admins[2]
		h.addNode("alpha")
		h.addNode("bravo")
		evil := h.fork()
		informed(t, h.auth, c, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(x.Public()) })
		victim := h.auth
		r1 := informed(t, evil, x, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(c.Public()) })
		r2 := informed(t, evil, x, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(a.Public()) })
		if err := victim.Inform(r1, r2); err != nil {
			t.Fatal(err)
		}
		informed(t, evil, x, func(b *Builder) (types.AUM, error) { return b.AddNode(h.newNode("rogue"), h.sealer()) })
		cp := informed(t, evil, x, func(b *Builder) (types.AUM, error) { return b.Checkpoint() })
		tail := informed(t, evil, x, func(b *Builder) (types.AUM, error) { return b.AddNode(h.newNode("rogue2"), h.sealer()) })
		fork := []types.AUM{cp, tail}
		err := victim.Rebase(fork)
		_, trusted := victim.TrustedState()
		if _, xAdmin := victim.State().Admin(x.Public()); err == nil && trusted == nil && xAdmin {
			t.Fatalf("try %d: a log under a fork alarm rebased onto the removed key's fork, its alarm gone", try)
		}
	}
}
