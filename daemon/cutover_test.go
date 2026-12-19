package daemon

import (
	"testing"
	"time"

	"github.com/nning/juist/trust/log"
	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

// A member whose clock ran ahead and was set back still numbers its
// announcements by it, and hears of the cut-over all the same.
func TestAMemberWhoseClockRanAheadCrossesTheCutOver(t *testing.T) {
	nw := newNetworkMutated(t, 3, func(nw *network) { nw.schema = types.SchemaNewKeys })
	m := &mesh{t: t, nw: nw, hub: &lanHub{}}
	clock := &passing{}
	for i := range 3 {
		auth, st := nw.authorityFor(t)
		m.nodes = append(m.nodes, m.startOn(t, i, nw.devices[i], auth, st, func(o *Options) {
			inTunnel(o)
			if i == 2 {
				o.Clock = clock.now
			}
		}))
	}
	author, ahead := m.nodes[0], m.nodes[2]
	waitFor(t, 30*time.Second, "the mesh to converge", m.converged)
	clock.advance(43 * time.Minute)
	waitFor(t, 60*time.Second, "the others to hold an announcement numbered ahead", func() bool {
		for _, n := range m.nodes[:2] {
			e, _ := n.d.endpoints.Get(ahead.id())
			if e.HintAlone() || time.Until(signedAt(e)) < 30*time.Minute {
				return false
			}
		}
		return true
	})
	m.waitForPairs(t, 60*time.Second, "every two members to hold a pair key", m.paired)
	clock.advance(-43 * time.Minute)
	if !pingUntil(author, ahead.overlayV4(), 20*time.Second) {
		t.Fatal("no tunnel to the member before the cut-over")
	}

	keys, err := author.d.NewKeys()
	if err != nil {
		t.Fatal(err)
	}
	author.d.authMu.Lock()
	rec, err := author.auth.Builder().CutOver(keys, nw.sealer())
	author.d.authMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := secrets.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := log.SignCutOver(&rec, nw.admin, recipient.Hybrid()); err != nil {
		t.Fatal(err)
	}
	if err := author.d.Inform([]types.AUM{rec}); err != nil {
		t.Fatal(err)
	}

	waitFor(t, 30*time.Second, "every member to cross", func() bool {
		for _, n := range m.nodes {
			if n.d.Status().Schema != types.SchemaMLDSA87 {
				return false
			}
		}
		return m.converged()
	})
	if !pingUntil(author, ahead.overlayV4(), 20*time.Second) {
		t.Fatal("no tunnel to the member past the cut-over")
	}
}
