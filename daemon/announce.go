package daemon

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/nning/juist/gossip"
	"github.com/nning/juist/internal/addrkey"
	"github.com/nning/juist/internal/underlay"
	"github.com/nning/juist/types"
)

// announcement returns this node's signed endpoint record, rebuilding it when
// the underlay addresses or the data-plane port change, and signing it again
// every [announceRenewal] though they do not. The sequence number is the
// wall clock, so a peer reads from it when the record was signed, and moves
// past a previous run's that a peer echoes back (see [Daemon.ownEchoed]).
func (d *Daemon) announcement() (gossip.Endpoint, bool) { return d.announce(announceRenewal) }

// publishedAnnouncement is [Daemon.announcement] for the DHT, freshly signed
// unless it just was: an item there is read long after it is put.
func (d *Daemon) publishedAnnouncement() (gossip.Endpoint, bool) { return d.announce(time.Minute) }

func (d *Daemon) announce(renew time.Duration) (gossip.Endpoint, bool) {
	// The interface scan is what makes a LAN with no internet work; the
	// addresses the data plane learned are what makes an off-LAN peer
	// reachable. Reflexive addresses are added to the scan, never substituted
	// for it.
	scanned, internal := d.underlayEndpoints()
	addrs := mergeEndpoints(gossip.SortAddrs(scanned), d.reachableLearned(d.manager.LocalEndpoints(), internal))
	walls := d.httpsOnly || d.manager.Walled()
	if walls {
		// Nothing reaches it but through a relay, which needs no address;
		// and none says to peers that it is walled.
		addrs = nil
	}
	relayInfo := d.relayInfo()
	home := uint16(d.manager.HomeRelay())
	shared := d.shareAnnounced(d.now())
	epoch, store := d.pqEpoch()

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.status.NotMember {
		// A removed device goes quiet on the LAN too: no beacons, no answers
		// to queries, no Self in a gossip hello. Re-enrollment arrives over
		// IPC, so it loses nothing it needs. A fork alarm does not gate this
		// — staying discoverable is how the resolving records arrive.
		return gossip.Endpoint{}, false
	}
	d.announcedWalls = walls
	e := gossip.Endpoint{
		Identity:   d.self,
		Disco:      d.discoPublic,
		Addrs:      addrs,
		GossipPort: d.gossipPort,
		Relay:      relayInfo,
		HomeRelay:  home,
		Exit:       d.servingExit,
		Subnets:    d.servingSubnets,
		DNS:        d.dnsPort,
		NoV4:       d.announcedNoV4,
		Published:  d.servingPublished,
		Share:      shared,
		Epoch:      epoch,
		PairStore:  store,
		Schema:     types.CurrentSchema,
		Rests:      d.rests,
	}
	switch {
	case d.sealing != nil && d.sealing.withheld:
		e.Addrs = nil
	case d.sealing != nil && len(addrs) > 0:
		sealed, err := addrkey.Seal(d.sealing.key, addrs)
		if err != nil {
			d.logf("daemon: sealing this node's addresses: %v", err)
			return gossip.Endpoint{}, false
		}
		e.Addrs, e.Sealed = nil, sealed
	}
	if d.logSchema == types.SchemaNewKeys {
		e.NewKeys = d.newKeys()
	}
	now := d.now()
	// Signed by the key of the schema it was signed at.
	renewal := d.signed != nil && d.signed.SameAs(&e) && d.signedAt == d.logSchema
	if d.announced != nil && renewal && now.Sub(d.announcedAt) < renew {
		return *d.announced.Clone(), true
	}
	if !renewal && d.seq != 0 {
		// Changed since the last one: a peer whose tunnel it breaks finds
		// the new one in the DHT or on the LAN, so it goes there at once.
		if d.dht != nil {
			d.dht.Kick()
		}
		if d.beacon != nil {
			d.beacon.Wake()
		}
	}
	e.Seq = d.nextSeq()
	if err := e.SignPQ(d.identity, d.logSchema); err != nil {
		d.logf("daemon: signing this node's announcement: %v", err)
		return gossip.Endpoint{}, false
	}
	d.announced, d.signed, d.signedAt, d.announcedAt = &e, &e, d.logSchema, now
	return *e.Clone(), true
}

// newKeys are this device's keys for the cut-over, endorsed, as its
// announcement names them; nil where they cannot be endorsed.
func (d *Daemon) newKeys() *types.MemberKeys {
	own := d.own.Load().recipient
	hybrid := own.Hybrid()
	cur, err := own.Recipient(types.SchemaNewKeys)
	var e types.PQSig
	if err == nil {
		e, err = d.identity.EndorseNewKeys(&hybrid, &cur)
	}
	if err != nil {
		d.logf("daemon: endorsing this device's new keys: %v", err)
		return nil
	}
	return &types.MemberKeys{Identity: d.self, Signing: d.identity.SigningKey87(), Hybrid: hybrid, Endorsement: e}
}

// NewKeys are the members' keys for the cut-over: this device's own and
// those other members' announcements name, each endorsed by the signing key
// the log names. A member whose keys are not known is left out.
func (d *Daemon) NewKeys() ([]types.MemberKeys, error) {
	state, err := d.TrustedState()
	if err != nil {
		return nil, err
	}
	if state.Schema() != types.SchemaNewKeys {
		return nil, fmt.Errorf("the network is at %v; members announce new keys at %v", state.Schema(), types.SchemaNewKeys)
	}
	var out []types.MemberKeys
	for _, n := range state.Nodes() {
		var k *types.MemberKeys
		if n.Identity == d.self {
			k = d.newKeys()
		} else if e, ok := d.endpoints.Get(n.Identity); ok && !e.HintAlone() {
			k = e.NewKeys
		}
		if k != nil && k.EndorsedFor(&n) {
			out = append(out, *k)
		}
	}
	return out, nil
}

// nextSeq returns a strictly increasing sequence number, seeded from the
// clock and kept across mesh restarts by the session. The caller holds d.mu.
func (d *Daemon) nextSeq() uint64 {
	d.seq = d.session.nextSeq(d.now())
	return d.seq
}

// ownEchoed takes this node's announcement as a peer holds it. One numbered
// at or past this run's that says something else is a previous run's, which
// peers keep over this run's until the next one is numbered past it. Only
// one signed by ML-DSA counts: a forged one could number it where no later
// one passes.
func (d *Daemon) ownEchoed(e gossip.Endpoint) {
	d.mu.Lock()
	behind := e.Seq >= d.seq && (d.signed == nil || !d.signed.SameAs(&e))
	d.mu.Unlock()
	k44, k87 := d.identity.SigningKey44(), d.identity.SigningKey87()
	if !behind || e.Verify() != nil || e.VerifyPQ(&k44) != nil && e.VerifyPQ(&k87) != nil {
		return
	}
	d.mu.Lock()
	d.session.passSeq(e.Seq)
	d.announced, d.signed = nil, nil
	d.mu.Unlock()
	d.MarkDirty()
}

// underlayEndpoints reports where this node's data plane can be reached from
// the local network, and the addresses of this host's that cannot be. The
// host's interfaces are read directly, since magicsock reports no endpoints
// without a STUN result or a DERP map and we want no third party. Down,
// loopback, link-local and overlay addresses are filtered out — the last would
// ask peers to reach the tunnel through the tunnel.
func (d *Daemon) underlayEndpoints() (eps []netip.AddrPort, internal []netip.Addr) {
	port := d.manager.LocalPort()
	if port == 0 {
		return nil, nil
	}
	// Cached briefly: this runs on every gossip session and discovery tick,
	// and enumerating interfaces is a syscall walk over every host address.
	now := d.now()
	d.mu.Lock()
	if d.addrsPort == port && now.Before(d.addrsUntil) {
		eps, internal = slices.Clone(d.addrs), slices.Clone(d.internal)
		d.mu.Unlock()
		return eps, internal
	}
	d.mu.Unlock()

	addrs, internal := underlay.Scan()
	for _, ip := range addrs {
		if d.usableUnderlay(ip) {
			eps = append(eps, netip.AddrPortFrom(ip, port))
		} else {
			internal = append(internal, ip)
		}
	}
	if len(eps) > gossip.MaxEndpointAddrs {
		eps = eps[:gossip.MaxEndpointAddrs]
	}
	d.mu.Lock()
	d.addrs, d.internal = slices.Clone(eps), slices.Clone(internal)
	d.addrsPort, d.addrsUntil = port, now.Add(underlayCacheFor)
	d.mu.Unlock()
	return eps, internal
}

// reachableLearned drops what the data plane reports that the interface scan
// refused: magicsock reads the same interfaces, but only knows to leave out
// Tailscale's ranges, not this network's overlay or a container bridge.
func (d *Daemon) reachableLearned(learned []netip.AddrPort, internal []netip.Addr) []netip.AddrPort {
	return slices.DeleteFunc(slices.Clone(learned), func(ap netip.AddrPort) bool {
		ip := ap.Addr().Unmap()
		return !d.usableUnderlay(ip) || slices.Contains(internal, ip)
	})
}

// underlayCacheFor is how long an interface scan is reused. Short enough that
// a laptop moving between networks re-announces within one discovery interval
// of arriving.
const underlayCacheFor = 2 * time.Second

func (d *Daemon) usableUnderlay(ip netip.Addr) bool {
	switch {
	case !ip.IsValid(), ip.IsLoopback(), ip.IsLinkLocalUnicast(),
		ip.IsLinkLocalMulticast(), ip.IsMulticast(), ip.IsUnspecified():
		return false
	case types.IsOverlayV4(ip):
		// An overlay v4 range, this network's or Tailscale's. A host
		// legitimately using one on its LAN cannot also be reached there by
		// members, so excluding it is right either way.
		return false
	case d.ula.IsValid() && d.ula.Contains(ip):
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return !slices.ContainsFunc(d.v4, func(r netip.Prefix) bool { return r.Contains(ip) })
}

// mergeEndpoints adds the addresses the data plane learned, such as reflexive
// ones, to the interface scan; neither is a superset of the other. Past what
// one announcement carries the learned ones are kept: truncating the sorted
// union would drop the reflexive address, usually the highest there is.
func mergeEndpoints(scanned, learned []netip.AddrPort) []netip.AddrPort {
	if len(learned) == 0 {
		return scanned
	}
	keep := gossip.SortAddrs(learned)
	if len(keep) > gossip.MaxEndpointAddrs {
		keep = keep[:gossip.MaxEndpointAddrs]
	}
	for _, ap := range scanned {
		if len(keep) >= gossip.MaxEndpointAddrs {
			break
		}
		if !slices.Contains(keep, ap) {
			keep = append(keep, ap)
		}
	}
	return gossip.SortAddrs(keep)
}

// onConnectivityChange is called by the data plane when the relay region it
// chose, or the set of addresses it believes it is reachable at, has moved.
// Both are in this node's announcement, so it is rebuilt and pushed: to the
// members awake where only a non-relay's addresses or walls moved, as peers
// push it on, and to all otherwise.
func (d *Daemon) onConnectivityChange() {
	// Run starts by announcing what is then, and nothing was announced
	// before.
	if !d.wired.Load() {
		return
	}
	home, walls := d.manager.HomeRelay(), d.httpsOnly || d.manager.Walled()
	d.mu.Lock()
	d.announced = nil
	homeSame := d.signed != nil && int(d.signed.HomeRelay) == home
	// Walls coming or going are no address a peer learns by disco: members
	// awake keep this device's home open for it, or stop, at once; one that
	// rests keeps none either way.
	wallsMoved := d.announcedWalls != walls
	homeKept := home != 0 && homeSame && !wallsMoved
	addrsAlone := homeSame && d.ownRelay.server == nil
	d.mu.Unlock()
	if d.beacon != nil {
		d.beacon.Wake()
	}
	// Saving, a new address with the home kept waits for the next reconcile
	// to push it, or the end of saving: peers reach this device through its
	// relay, and disco tells them the address there, which a NAT renumbers
	// for an idle phone often.
	if homeKept && d.pace.Saving() {
		d.addrsWaiting.Store(true)
		// Saving may have ended since: then nothing else pushes it soon.
		if d.pace.Saving() || !d.addrsWaiting.Swap(false) {
			return
		}
	}
	if !addrsAlone {
		d.MarkDirty()
		return
	}
	d.announceSoon()
}
