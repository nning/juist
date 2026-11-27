package daemon

import (
	"testing"

	"github.com/nning/juist/internal/pairkey"
	"github.com/nning/juist/types"
)

// A pair message its sender did not sign moves nothing (pairkey.pvl: the
// signature is verified before anything is taken).
func TestAnUnsignedPairMessageMovesNothing(t *testing.T) {
	f := newReconcileFixtureWith(t, 6, func(*Options) {})
	self := f.self.record.WireGuard
	var led *device
	for _, dev := range f.nw.devices[1:] {
		f.learn(t, dev, 7001)
		if led == nil && pairkey.Leads(self, dev.record.WireGuard) {
			led = dev
		}
	}
	if led == nil {
		t.Skip("this device leads no pair in this draw")
	}
	if err := f.d.Reconcile(); err != nil {
		t.Fatal(err)
	}
	offer := f.d.pairMsg(led.record.Identity)
	if offer == nil || offer.CT == nil {
		t.Fatal("no offer for the peer")
	}
	env, ok := f.d.pairEnvFor(led.record.Identity)
	if !ok {
		t.Fatal("no pair with the peer")
	}
	var store uint64
	f.d.readPairs(func(s *pairkey.Store) { store = s.ID() })
	f.d.onPair(&pairkey.Msg{From: env.Peer.ID, To: env.Self.ID, Store: env.PeerStore, ToStore: store,
		FromWG: env.Peer.WG, ToWG: env.Self.WG, Gen: offer.Gen, Epoch: offer.Epoch, CT: make([]byte, len(offer.CT))})
	if m := f.d.pairMsg(led.record.Identity); m == nil || m.CT == nil {
		t.Fatal("an unsigned answer withdrew the offer")
	}
}

// In a network at SchemaPairFS, a peer whose build is older is offered no
// pair key without one drawn for it.
func TestAnOlderPeerIsOfferedNoKeyUndrawn(t *testing.T) {
	nw := newNetworkMutated(t, 2, func(nw *network) {
		if !pairkey.Leads(nw.devices[0].record.WireGuard, nw.devices[1].record.WireGuard) {
			nw.devices[0], nw.devices[1] = nw.devices[1], nw.devices[0]
		}
	})
	f := newReconcileFixtureOn(t, nw, nil)
	if got := f.auth.State().Schema(); got < types.SchemaPairFS {
		t.Fatalf("the network is at %v", got)
	}
	led := nw.devices[1]
	f.learnAt(t, led, 7001, types.SchemaPairFS-1)
	if err := f.d.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if m := f.d.pairMsg(led.record.Identity); m != nil && m.CT != nil && m.EK == nil {
		t.Fatalf("generation %d is offered without a key drawn for it", m.Gen)
	}
}
