package conn

import (
	"maps"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
)

// withPeerPSK is withPSK, marking the key a confirmed pair key where paired
// says so, with access.
func withPeerPSK(t *testing.T, n, other *node, psk [32]byte, paired bool, access *Access) {
	t.Helper()
	p := other.peer()
	p.PSK, p.Paired, p.Access = psk, paired, access
	if err := n.mgr.SetPeers([]Peer{p}); err != nil {
		t.Fatal(err)
	}
}

// withPSK is n's peer set for other, every handshake mixing in psk.
func withPSK(t *testing.T, n, other *node, psk [32]byte) {
	t.Helper()
	p := other.peer()
	p.PSK = psk
	if err := n.mgr.SetPeers([]Peer{p}); err != nil {
		t.Fatal(err)
	}
}

func lastHandshake(n, other *node) time.Time {
	return n.mgr.Tunnels()[other.id].LastHandshake
}

// handshakeAgain has n's next packet to other start a handshake, and sends
// one, reporting whether a handshake completed after since within wait.
func handshakeAgain(t *testing.T, n, other *node, since time.Time, wait time.Duration) bool {
	t.Helper()
	n.mgr.(*tsManager).eng.MarkDevicePeerForHandshake(other.nodeKey.Public())
	until := time.Now().Add(wait)
	for time.Now().Before(until) {
		ping(t, n, other.pingAddr(), time.Second)
		if lastHandshake(n, other).After(since) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

// Exit criterion (1) of M15, through both paths a preshared key takes into
// the engine (docs/07-embedding-notes.md): a peer created on first contact
// takes it from the config lookup, and one already active from SetPeers in
// place, keeping its session, so the next handshake mixes it in. A peer
// holding the right WireGuard key but another preshared key completes no
// handshake.
func TestHandshakesCarryThePresharedKey(t *testing.T) {
	t.Parallel()
	a := newNode(t, 1, "100.64.0.1/32", "fd7a:115c:a1e0::1/128")
	b := newNode(t, 2, "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	k1, k2, k3 := [32]byte{1}, [32]byte{2}, [32]byte{3}

	withPSK(t, a, b, k1)
	withPSK(t, b, a, k2)
	if res, ok := pingUntil(t, a, b.pingAddr(), 12*time.Second); ok {
		t.Fatalf("a peer holding another preshared key was reached: %+v", res)
	}
	if !lastHandshake(a, b).IsZero() || !lastHandshake(b, a).IsZero() {
		t.Fatal("a handshake completed under two preshared keys")
	}

	// b's peer for a exists by now, created by a's initiations: the key
	// reaches it in place.
	withPSK(t, b, a, k1)
	if _, ok := pingUntil(t, a, b.pingAddr(), 30*time.Second); !ok {
		t.Fatal("a and b holding one preshared key did not reach each other")
	}

	// Both change keys: the session stays, and the next handshake mixes in
	// the new key.
	before := lastHandshake(a, b)
	withPSK(t, a, b, k2)
	withPSK(t, b, a, k2)
	if _, ok := ping(t, a, b.pingAddr(), 2*time.Second); !ok {
		t.Fatal("changing the preshared key dropped the session")
	}
	time.Sleep(10 * time.Millisecond)
	if !handshakeAgain(t, a, b, before, 10*time.Second) {
		t.Fatal("no handshake completed under the new preshared key")
	}

	// One side alone changes: the session still carries traffic, but no
	// handshake completes.
	before = lastHandshake(a, b)
	withPSK(t, a, b, k3)
	if _, ok := ping(t, a, b.pingAddr(), 2*time.Second); !ok {
		t.Fatal("a preshared key changed on one side dropped the session")
	}
	if handshakeAgain(t, a, b, before, 8*time.Second) {
		t.Fatal("a handshake completed under two preshared keys")
	}
}

// A peer given a preshared key where it had none loses the session it had,
// which mixes in none: what it carries next takes a handshake under the key.
func TestAKeyWhereThereWasNoneEndsTheSession(t *testing.T) {
	t.Parallel()
	a := newNode(t, 1, "100.64.0.1/32", "fd7a:115c:a1e0::1/128")
	b := newNode(t, 2, "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	withPSK(t, a, b, [32]byte{})
	withPSK(t, b, a, [32]byte{})
	if _, ok := pingUntil(t, a, b.pingAddr(), 30*time.Second); !ok {
		t.Fatal("a and b holding no preshared key did not reach each other")
	}
	before := lastHandshake(a, b)
	withPSK(t, a, b, [32]byte{1})
	if res, ok := pingUntil(t, a, b.pingAddr(), 6*time.Second); ok {
		t.Fatalf("the session without a key still carried traffic: %+v", res)
	}
	withPSK(t, b, a, [32]byte{1})
	if _, ok := pingUntil(t, a, b.pingAddr(), 30*time.Second); !ok {
		t.Fatal("no tunnel under the key both hold")
	}
	if !lastHandshake(a, b).After(before) {
		t.Error("no handshake under the key")
	}
}

// A peer the engine creates with the key it had, from a lookup made before
// SetPeers gave it one, passes nothing, and loses whatever session it made
// once the reset is repeated.
func TestAPeerCreatedWithTheKeyItHadPassesNothing(t *testing.T) {
	t.Parallel()
	a := newNode(t, 1, "100.64.0.1/32", "fd7a:115c:a1e0::1/128")
	b := newNode(t, 2, "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	withPSK(t, a, b, [32]byte{})
	withPSK(t, b, a, [32]byte{})
	if _, ok := pingUntil(t, b, a.pingAddr(), 30*time.Second); !ok {
		t.Fatal("a and b holding no preshared key did not reach each other")
	}
	m := a.mgr.(*tsManager)
	withPSK(t, a, b, [32]byte{1})
	// The race: a's engine creates its peer for b from the snapshot before.
	m.apply.Lock()
	keyed := m.state.Load()
	keyless := *keyed
	keyless.peers = maps.Clone(keyed.peers)
	p := keyless.peers[b.nodeKey.Public()]
	p.PSK = [32]byte{}
	keyless.peers[b.nodeKey.Public()] = p
	m.state.Store(&keyless)
	m.apply.Unlock()
	withPSK(t, b, a, [32]byte{2})
	withPSK(t, b, a, [32]byte{})
	before := time.Now()
	for !lastHandshake(b, a).After(before) && time.Since(before) < keyingSettle {
		ping(t, b, a.pingAddr(), 200*time.Millisecond)
	}
	m.apply.Lock()
	m.state.Store(keyed)
	m.apply.Unlock()
	if !lastHandshake(b, a).After(before) {
		t.Skip("no handshake within the window this test needs")
	}
	if _, ok := ping(t, b, a.pingAddr(), time.Second); ok {
		t.Error("a peer newly keyed passed traffic before its reset was repeated")
	}
	time.Sleep(keyingSettle)
	if res, ok := pingUntil(t, b, a.pingAddr(), 6*time.Second); ok {
		t.Fatalf("a session without the key outlived the repeated reset: %+v", res)
	}
}

// Moving onto a confirmed pair key drops the group-key session, moving
// between confirmed pair keys keeps the session, and falling back off a pair
// key drops it again.
func TestPairingAndUnpairingEndTheSession(t *testing.T) {
	t.Parallel()
	a := newNode(t, 1, "100.64.0.1/32", "fd7a:115c:a1e0::1/128")
	b := newNode(t, 2, "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	group, pair1, pair2 := [32]byte{1}, [32]byte{2}, [32]byte{3}

	withPeerPSK(t, a, b, group, false, nil)
	withPeerPSK(t, b, a, group, false, nil)
	if _, ok := pingUntil(t, a, b.pingAddr(), 30*time.Second); !ok {
		t.Fatal("a and b on the group key did not reach each other")
	}
	before := lastHandshake(a, b)

	withPeerPSK(t, a, b, pair1, true, nil)
	if res, ok := pingUntil(t, a, b.pingAddr(), 6*time.Second); ok {
		t.Fatalf("the group-key session still carried traffic after pairing: %+v", res)
	}
	withPeerPSK(t, b, a, pair1, true, nil)
	if _, ok := pingUntil(t, a, b.pingAddr(), 30*time.Second); !ok {
		t.Fatal("no tunnel under the confirmed pair key")
	}
	if !lastHandshake(a, b).After(before) {
		t.Error("no handshake under the confirmed pair key")
	}

	withPeerPSK(t, a, b, pair2, true, nil)
	withPeerPSK(t, b, a, pair2, true, nil)
	if _, ok := ping(t, a, b.pingAddr(), 2*time.Second); !ok {
		t.Fatal("moving between confirmed pair keys dropped the session")
	}

	before = lastHandshake(a, b)
	withPeerPSK(t, a, b, group, false, nil)
	if res, ok := pingUntil(t, a, b.pingAddr(), 6*time.Second); ok {
		t.Fatalf("the pair-key session still carried traffic after unpairing: %+v", res)
	}
	withPeerPSK(t, b, a, group, false, nil)
	if _, ok := pingUntil(t, a, b.pingAddr(), 30*time.Second); !ok {
		t.Fatal("no tunnel after both fell back to the group key")
	}
	if !lastHandshake(a, b).After(before) {
		t.Error("no handshake after falling back to the group key")
	}
}

type countingTUN struct {
	*echoTUN
	echoes atomic.Int32
}

func (d *countingTUN) Write(bufs [][]byte, offset int) (int, error) {
	var p packet.Parsed
	for _, buf := range bufs {
		p.Decode(buf[offset:])
		if p.IsEchoRequest() {
			d.echoes.Add(1)
		}
	}
	return d.echoTUN.Write(bufs, offset)
}

// Packets staged while waiting for a pair-key handshake are flushed when the
// peer falls back to the group key, never sent once the group-key handshake
// completes.
func TestUnpairingDropsStagedPackets(t *testing.T) {
	t.Parallel()
	aTun := newEchoTUN()
	bTun := &countingTUN{echoTUN: newEchoTUN()}
	a := startNode(t, 1, "100.64.0.1/32", "fd7a:115c:a1e0::1/128", func(o *Options) {
		o.Tun, o.RespondToPing = aTun, false
	})
	b := startNode(t, 2, "100.64.0.2/32", "fd7a:115c:a1e0::2/128", func(o *Options) {
		o.Tun, o.RespondToPing = bTun, false
	})
	group, pairA, pairB := [32]byte{1}, [32]byte{2}, [32]byte{3}

	withPeerPSK(t, a, b, group, false, nil)
	withPeerPSK(t, b, a, group, false, nil)
	if _, ok := pingUntil(t, a, b.addrs[0].Addr(), 30*time.Second); !ok {
		t.Fatal("a and b did not reach each other")
	}
	bTun.echoes.Store(0)

	// Mismatched pair keys: no handshake completes, so an outbound user packet
	// sits in wireguard-go's staged queue past the outbound filter.
	withPeerPSK(t, a, b, pairA, true, nil)
	withPeerPSK(t, b, a, pairB, true, nil)
	hdr := packet.ICMP4Header{
		IP4Header: packet.IP4Header{IPProto: ipproto.ICMPv4, Src: a.addrs[0].Addr(), Dst: b.addrs[0].Addr()},
		Type:      packet.ICMP4EchoRequest,
		Code:      packet.ICMP4NoCode,
	}
	aTun.replies <- packet.Generate(&hdr, []byte("staged"))
	time.Sleep(200 * time.Millisecond)

	// a falls back to the group key with user traffic blocked; b emulates an
	// older peer that still accepts user traffic on the group key.
	withPeerPSK(t, a, b, group, false, &Access{Nothing: true})
	withPeerPSK(t, b, a, group, false, nil)
	probed := make(chan bool, 1)
	deadline := time.Now().Add(30 * time.Second)
	for {
		a.mgr.Probe(b.addrs[0].Addr(), time.Second, func(ok bool) { probed <- ok })
		if <-probed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("probe on the group key did not succeed")
		}
	}
	time.Sleep(300 * time.Millisecond)
	if got := bTun.echoes.Load(); got != 0 {
		t.Fatalf("%d staged user packets crossed on the group key after fallback", got)
	}
}

// probingEngine records whether the confiner passes pkt at the moment the
// peer it is for loses its session.
type probingEngine struct {
	wgengine.Engine
	m      *tsManager
	pkt    []byte
	opened atomic.Bool
}

func (e *probingEngine) SyncDevicePeer(nk key.NodePublic) {
	if ev := e.m.evicting.Load(); ev != nil && *ev == nk && e.m.confiner.out(parsed(e.pkt), nil) == filter.Accept {
		e.opened.Store(true)
	}
	e.Engine.SyncDevicePeer(nk)
}

// A peer moving onto a confirmed pair key gets its access only once the
// session on the group key is gone.
func TestPairingOpensNothingBeforeTheGroupKeySessionEnds(t *testing.T) {
	t.Parallel()
	a := newNode(t, 1, "100.64.0.1/32", "fd7a:115c:a1e0::1/128")
	b := newNode(t, 2, "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	group, pair := [32]byte{1}, [32]byte{2}
	withPeerPSK(t, a, b, group, false, nil)
	withPeerPSK(t, b, a, group, false, nil)
	if _, ok := pingUntil(t, b, a.pingAddr(), 30*time.Second); !ok {
		t.Fatal("a and b on the group key did not reach each other")
	}
	withPeerPSK(t, a, b, group, false, ownOnlyAccess())
	m := a.mgr.(*tsManager)
	pe := &probingEngine{Engine: m.eng, m: m, pkt: tcpPacket(ap("100.64.0.1:40000"), ap("100.64.0.2:22"), tcpSyn)}
	m.apply.Lock()
	m.eng = pe
	m.apply.Unlock()
	withPeerPSK(t, a, b, pair, true, nil)
	m.apply.Lock()
	_, keying := m.keying[b.nodeKey.Public()]
	m.apply.Unlock()
	if keying {
		t.Skip("the pairing took the slow path, which this test does not cover")
	}
	if pe.opened.Load() {
		t.Error("user traffic passed the confiner while the group-key session was still held")
	}
	if got := m.confiner.out(parsed(pe.pkt), nil); got != filter.Accept {
		t.Errorf("after pairing: %v", got)
	}
}

// A lookup the engine may still act on keeps a peer moving onto a pair key
// passing nothing until its reset is repeated; one made and used alone does
// not.
func TestALookupStillInFlightHoldsAPairingPeer(t *testing.T) {
	t.Parallel()
	for _, inFlight := range []bool{false, true} {
		a := newNode(t, 1, "100.64.0.1/32", "fd7a:115c:a1e0::1/128")
		b := newNode(t, 2, "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
		withPeerPSK(t, a, b, [32]byte{1}, false, nil)
		withPeerPSK(t, b, a, [32]byte{1}, false, nil)
		if _, ok := pingUntil(t, b, a.pingAddr(), 30*time.Second); !ok {
			t.Fatal("a and b on the group key did not reach each other")
		}
		m := a.mgr.(*tsManager)
		if inFlight {
			m.peerConfig(b.nodeKey.Public())
		}
		withPeerPSK(t, a, b, [32]byte{2}, true, nil)
		m.apply.Lock()
		_, held := m.keying[b.nodeKey.Public()]
		m.apply.Unlock()
		if held != inFlight {
			t.Errorf("a lookup in flight %v: held %v", inFlight, held)
		}
	}
}

// Lookups of keys that are no peer's, as handshakes from strangers make,
// and peers that left keep no state.
func TestLookupsKeepNoStateForWhatIsNoPeer(t *testing.T) {
	t.Parallel()
	a := newNode(t, 1, "100.64.0.1/32", "fd7a:115c:a1e0::1/128")
	b := newNode(t, 2, "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	withPeerPSK(t, a, b, [32]byte{1}, false, nil)
	withPeerPSK(t, a, b, [32]byte{2}, true, nil)
	m := a.mgr.(*tsManager)
	for range 1000 {
		if _, ok := m.peerConfig(key.NewNode().Public()); ok {
			t.Fatal("a stranger's key has a config")
		}
	}
	if err := a.mgr.SetPeers(nil); err != nil {
		t.Fatal(err)
	}
	m.apply.Lock()
	m.lookupMu.Lock()
	n := len(m.totalCalls) + len(m.syncCalls) + len(m.everReset)
	m.lookupMu.Unlock()
	m.apply.Unlock()
	if n != 0 {
		t.Errorf("%d entries kept for keys that are no peer's", n)
	}
}
