package log

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

// cutOverHarness is a network at schema 27 with admins admin keys, a quorum
// of one, and members.
func cutOverHarness(t *testing.T, admins int, members ...string) (*harness, []types.NodeRecord) {
	t.Helper()
	h := newHarnessWith(t, admins, 1, func(s *types.Snapshot) { s.Schema = types.SchemaNewKeys })
	var nodes []types.NodeRecord
	for _, name := range members {
		nodes = append(nodes, h.addNode(name))
	}
	return h, nodes
}

// newKeys are the keys each member announces for the cut-over.
func (h *harness) newKeys(nodes []types.NodeRecord) []types.MemberKeys {
	h.t.Helper()
	var keys []types.MemberKeys
	for _, n := range nodes {
		id, priv := h.nodeIDs[n.Identity], h.nodeKeys[n.Identity]
		hybrid := priv.Hybrid()
		cur, err := priv.Recipient(types.SchemaNewKeys)
		if err != nil {
			h.t.Fatal(err)
		}
		e, err := id.EndorseNewKeys(&hybrid, &cur)
		if err != nil {
			h.t.Fatal(err)
		}
		keys = append(keys, types.MemberKeys{Identity: n.Identity, Signing: id.SigningKey87(), Hybrid: hybrid, Endorsement: e})
	}
	return keys
}

// cutOver builds the cut-over for nodes, signed by admins.
func (h *harness) cutOver(nodes []types.NodeRecord, admins ...types.PrivateIdentity) types.AUM {
	h.t.Helper()
	aum, err := h.auth.Builder().CutOver(h.newKeys(nodes), h.sealer())
	if err != nil {
		h.t.Fatal(err)
	}
	for _, a := range admins {
		k, err := secrets.GenerateKeys()
		if err != nil {
			h.t.Fatal(err)
		}
		if err := SignCutOver(&aum, a, k.Hybrid()); err != nil {
			h.t.Fatal(err)
		}
	}
	return aum
}

// The cut-over moves every member and admin key to ML-DSA-87 and the epoch
// to MLKEM1024-P384, which each member opens with its new key.
func TestACutOverMovesEveryKey(t *testing.T) {
	h, nodes := cutOverHarness(t, 2, "laptop", "phone")
	aum := h.cutOver(nodes, h.admins...)
	if err := h.auth.Inform(aum); err != nil {
		t.Fatal(err)
	}
	s := h.auth.State()
	if s.Schema() != types.SchemaMLDSA87 {
		t.Fatalf("the network is at %v", s.Schema())
	}
	for _, n := range s.Nodes() {
		if !n.Signing.Is87() || n.Hybrid == nil || *n.Signing != h.nodeIDs[n.Identity].SigningKey87() {
			t.Errorf("%s keeps its old keys", n.Name)
		}
	}
	for _, a := range s.Admins() {
		if !a.Signing.Is87() {
			t.Errorf("%s keeps its ML-DSA-44 key", a.Name)
		}
	}
	rec := s.EpochRecord()
	if rec.Suite != types.SuiteHybridP384MLKEM1024 {
		t.Fatalf("the epoch is sealed under %v", rec.Suite)
	}
	for _, n := range nodes {
		if got, err := secrets.Open(rec, n.Identity, h.nodeKeys[n.Identity]); err != nil || got != h.secrets[rec.Epoch] {
			t.Errorf("%s cannot open the new epoch: %v", n.Name, err)
		}
	}
}

// A quorum is not enough: every admin key signs the cut-over, carrying its
// own new key.
func TestACutOverNeedsEveryAdminKey(t *testing.T) {
	h, nodes := cutOverHarness(t, 2, "laptop")
	aum := h.cutOver(nodes, h.admins[0])
	if st := h.auth.State().SignatureStatus(&aum); st.Authorized() {
		t.Fatal("a cut-over signed by one of two admin keys is authorized")
	}
	if err := h.auth.Inform(aum); err == nil || h.auth.State().Schema() != types.SchemaNewKeys {
		t.Fatalf("a cut-over without every admin key was taken: %v", err)
	}
	// Signed as any other record, by the old key, it is no admin key's.
	plain := h.cutOver(nodes)
	for _, a := range h.admins {
		if err := h.sign(&plain, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.auth.Inform(plain); err == nil {
		t.Fatal("a cut-over signed without the admins' new keys was taken")
	}
}

// An admin key's signature carries only the recipient key its signing key
// endorsed, and a new key its identity endorsed.
func TestACutOverTakesOnlyTheAdminKeysEndorsedKeys(t *testing.T) {
	h, nodes := cutOverHarness(t, 1, "laptop")
	other, err := types.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	k, err := secrets.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*types.Signature){
		"another recipient key":      func(s *types.Signature) { s.Hybrid = new(k.Hybrid()) },
		"another identity's new key": func(s *types.Signature) { s.KeyEndorsement = other.Endorsement(types.SchemaMLDSA87) },
	} {
		aum := h.cutOver(nodes, h.admins...)
		spoil(&aum.Signatures[0])
		auth := h.fork()
		if err := auth.Inform(aum); err == nil || auth.State().Schema() != types.SchemaNewKeys {
			t.Errorf("a cut-over whose admin signature carries %s was taken: %v", name, err)
		}
	}
}

// Each member's new keys are those its own signing key endorsed, and every
// member has them.
func TestACutOverTakesOnlyEndorsedKeys(t *testing.T) {
	h, nodes := cutOverHarness(t, 1, "laptop", "phone")
	keys := h.newKeys(nodes)
	keys[0].Endorsement = keys[1].Endorsement
	if aum, err := h.auth.Builder().CutOver(keys, h.sealer()); err == nil && h.auth.Inform(h.signCutOver(aum)) == nil {
		t.Fatal("a cut-over naming keys the member did not endorse was taken")
	}
	if _, err := h.auth.Builder().CutOver(h.newKeys(nodes[:1]), h.sealer()); err == nil {
		t.Fatal("a cut-over leaving a member out was built")
	}
	whole := h.cutOver(nodes)
	whole.CutOver.Members = whole.CutOver.Members[:1]
	if err := h.auth.Inform(h.signCutOver(whole)); err == nil {
		t.Fatal("a cut-over leaving a member out was taken")
	}
}

func (h *harness) signCutOver(aum types.AUM) types.AUM {
	h.t.Helper()
	aum.Signatures = nil
	for _, a := range h.admins {
		k, err := secrets.GenerateKeys()
		if err != nil {
			h.t.Fatal(err)
		}
		if err := SignCutOver(&aum, a, k.Hybrid()); err != nil {
			h.t.Fatal(err)
		}
	}
	return aum
}

// Past the cut-over an ML-DSA-44 signature counts for nothing, and below it
// an ML-DSA-87 one.
func TestTheCutOverDecidesWhichSignatureCounts(t *testing.T) {
	h, nodes := cutOverHarness(t, 1, "laptop")
	early, err := h.auth.Builder().SetQuorum(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := early.SignAt(h.admins[0], types.SchemaMLDSA87); err != nil {
		t.Fatal(err)
	}
	if err := h.auth.Inform(early); err == nil {
		t.Fatal("below the cut-over a record signed by ML-DSA-87 was taken")
	}
	if err := h.auth.Inform(h.cutOver(nodes, h.admins...)); err != nil {
		t.Fatal(err)
	}
	late, err := h.auth.Builder().AddNode(h.newNode("phone"), h.sealer())
	if err != nil {
		t.Fatal(err)
	}
	if err := late.SignAt(h.admins[0], types.SchemaNewKeys); err != nil {
		t.Fatal(err)
	}
	if err := h.auth.Inform(late); err == nil {
		t.Fatal("past the cut-over a record signed by ML-DSA-44 was taken")
	}
	h.apply(h.auth.Builder().AddNode(h.newNode("phone"), h.sealer()))
}

// A branch that holds the cut-over beats one that does not, a removal's
// included, in either order.
func TestTheCutOverWinsForkChoice(t *testing.T) {
	h, nodes := cutOverHarness(t, 1, "laptop", "victim")
	cut := h.cutOver(nodes, h.admins...)
	removal, err := h.auth.Builder().RemoveNode(nodes[1].Identity, h.sealer())
	if err != nil {
		t.Fatal(err)
	}
	h.signQuorum(&removal)
	for i, order := range [][]types.AUM{{removal, cut}, {cut, removal}} {
		auth := h.fork()
		_ = auth.Inform(order...)
		if auth.Head() != cut.Hash() || auth.State().Schema() != types.SchemaMLDSA87 {
			t.Fatalf("order %d: the head is not the cut-over", i)
		}
	}
}

// signedAt builds a record on s and signs it with key at s's schema.
func signedAt(t *testing.T, s *State, key types.PrivateIdentity, build func(*Builder) (types.AUM, error)) types.AUM {
	t.Helper()
	aum, err := build(NewBuilder(s))
	if err != nil {
		t.Fatal(err)
	}
	if err := aum.SignAt(key, s.Schema()); err != nil {
		t.Fatal(err)
	}
	return aum
}

// A removed admin key, a quorum alone at the fork, takes no chain back by
// removing its remover and cutting over alone: the fork alarms.
func TestARemovedKeyCannotCutOverAlone(t *testing.T) {
	h, nodes := cutOverHarness(t, 2, "laptop", "phone")
	honest, mallory := h.admins[0], h.admins[1]
	at := h.auth.State()
	evil := h.fork()

	removal := signedAt(t, at, honest, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(mallory.Public()) })
	if err := h.auth.Inform(removal); err != nil {
		t.Fatal(err)
	}
	if _, err := h.auth.TrustedState(); err != nil {
		t.Fatal(err)
	}

	coup := signedAt(t, at, mallory, func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(honest.Public()) })
	if err := evil.Inform(coup); err != nil {
		t.Fatal(err)
	}
	// The members' endorsed new keys are public, in their announcements.
	co, err := evil.Builder().CutOver(h.newKeys(nodes), h.sealer())
	if err != nil {
		t.Fatal(err)
	}
	k, err := secrets.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := SignCutOver(&co, mallory, k.Hybrid()); err != nil {
		t.Fatal(err)
	}
	if err := evil.Inform(co); err != nil {
		t.Fatal(err)
	}

	_ = h.auth.Inform(coup, co)
	if st, err := h.auth.TrustedState(); err == nil {
		_, honestIn := st.Admin(honest.Public())
		_, malloryIn := st.Admin(mallory.Public())
		t.Fatalf("alarm=%v; trusted state: schema %v, honest admin %v, removed key admin %v",
			h.auth.Alarm(), st.Schema(), honestIn, malloryIn)
	}
	if h.auth.Alarm() == nil {
		t.Fatal("no fork alarm")
	}
}

// A cut-over beside a removal of an admin key that signed it, honest both,
// wins without an alarm: the cut-over keeps its quorum without that key.
func TestACutOverBesideARemovalOfItsSignerRaisesNoAlarm(t *testing.T) {
	h, nodes := cutOverHarness(t, 2, "laptop")
	at := h.auth.State()
	cut := h.cutOver(nodes, h.admins...)
	removal := signedAt(t, at, h.admins[0], func(b *Builder) (types.AUM, error) { return b.RemoveAdminKey(h.admins[1].Public()) })
	for i, order := range [][]types.AUM{{removal, cut}, {cut, removal}} {
		auth := h.fork()
		_ = auth.Inform(order...)
		if auth.Head() != cut.Hash() || auth.Alarm() != nil {
			t.Fatalf("order %d: head is the cut-over %v, alarm %v", i, auth.Head() == cut.Hash(), auth.Alarm())
		}
	}
}

// A member's new keys endorsed before it rotated its recipient key do not
// enter at the cut-over; endorsed after, they do, and open the new epoch.
// A removal that loses to a cut-over is to be redone, though its epoch is
// sealed under the suite before it.
func TestARemovalBesideACutOverIsRedoneRatherThanAlarmed(t *testing.T) {
	h, nodes := cutOverHarness(t, 2, "laptop", "phone")
	at := h.auth.State()
	cut := h.cutOver(nodes, h.admins...)
	removal := signedAt(t, at, h.admins[0], func(b *Builder) (types.AUM, error) { return b.RemoveNode(nodes[1].Identity, h.sealer()) })
	_ = h.auth.Inform(removal, cut)
	var redo []types.Hash
	for _, o := range h.auth.Orphans() {
		redo = append(redo, o.Unrevoked...)
	}
	if h.auth.Head() != cut.Hash() || h.auth.Alarm() != nil || len(redo) != 1 || redo[0] != removal.Hash() {
		t.Fatalf("head is the cut-over %v, alarm %v, to redo %v", h.auth.Head() == cut.Hash(), h.auth.Alarm(), redo)
	}
}

func TestACutOverRefusesKeysEndorsedBeforeARotation(t *testing.T) {
	h, nodes := cutOverHarness(t, 1, "laptop")
	n := nodes[0]
	stale := h.newKeys(nodes)
	fresh, err := secrets.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	x, m, err := fresh.Public()
	if err != nil {
		t.Fatal(err)
	}
	rotate, err := h.auth.Builder().RotateNodeKey(n.Identity, types.NodeKeys{WireGuard: n.WireGuard, X25519: x, MLKEM: m}, h.sealer())
	h.apply(rotate, err, h.nodeIDs[n.Identity])
	h.nodeKeys[n.Identity] = fresh

	if co, err := h.auth.Builder().CutOver(stale, h.sealer()); err == nil {
		for _, a := range h.admins {
			k, err := secrets.GenerateKeys()
			if err != nil {
				t.Fatal(err)
			}
			if err := SignCutOver(&co, a, k.Hybrid()); err != nil {
				t.Fatal(err)
			}
		}
		if err := h.auth.Inform(co); err == nil {
			t.Fatal("a cut-over took keys endorsed before the member's rotation")
		}
	}

	if err := h.auth.Inform(h.cutOver(nodes, h.admins...)); err != nil {
		t.Fatal(err)
	}
	rec := h.auth.State().EpochRecord()
	if got, err := secrets.Open(rec, n.Identity, fresh); err != nil || got != h.secrets[rec.Epoch] {
		t.Fatalf("the member's current keys cannot open the new epoch: %v", err)
	}
}

// The upgrade to the new keys' schema is refused above its cap on members,
// naming the count.
func TestTheUpgradeIsRefusedAboveTheMembersCap(t *testing.T) {
	h := newHarnessWith(t, 1, 1, func(s *types.Snapshot) { s.Schema = types.SchemaNewKeys - 1 })
	st := h.auth.State().clone()
	for i := len(st.nodes); i <= types.MaxNodesAt(types.SchemaNewKeys); i++ {
		var id types.Identity
		id[0], id[1] = byte(i), byte(i>>8)
		st.nodes[id] = &types.NodeRecord{Identity: id}
	}
	_, err := NewBuilder(st).SchemaUpgrade(types.SchemaNewKeys)
	want := fmt.Sprintf("the network has %d members", types.MaxNodesAt(types.SchemaNewKeys)+1)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("an upgrade at %d members: %v", len(st.nodes), err)
	}
}
