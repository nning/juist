package conn

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"tailscale.com/net/netcheck"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine"
)

// SetRelays installs the relay set. It is separate from SetPeers because the
// two change for different reasons: a relay set moves when a role is granted
// or a relay restarts, and installing it re-runs the data plane's latency
// probes, which an unchanged set must not.
func (m *tsManager) SetRelays(relays []Relay) error {
	if err := validateRelays(relays); err != nil {
		return err
	}
	relays = slices.Clone(relays)
	for i := range relays {
		relays[i].Addrs = slices.Clone(relays[i].Addrs)
	}
	slices.SortFunc(relays, func(a, b Relay) int { return a.Region - b.Region })

	m.apply.Lock()
	defer m.apply.Unlock()
	if m.closed {
		return errors.New("conn: manager is closed")
	}
	if sameRelays(m.relays, relays) {
		return nil
	}
	m.relays = relays
	// Names dropped are kept, up to a bound: a dial begun under the old
	// map still asks the proxy hook, which must not send it direct.
	// Tailscale's names, kept apart once named, take none of the bound.
	had := *m.named.Load()
	named := slices.DeleteFunc(slices.Clone(had), isPublicName)
	for _, r := range relays {
		if r.Name != "" && !slices.Contains(named, r.Name) {
			named = append(named, r.Name)
		}
	}
	if len(named) > maxProxiedNames {
		named = named[len(named)-maxProxiedNames:]
	}
	if m.publicDERP.Load() || slices.ContainsFunc(had, isPublicName) {
		named = withPublicNames(named)
	}
	m.named.Store(&named)
	// Relays of their own are tried for a home again, whatever the last
	// report reached.
	m.relayMissing.Store(false)
	m.installDERPMap(relays)
	if len(relays) == 0 && !m.publicDERP.Load() {
		// Nothing will report a home region again, and a stale one would be
		// announced to peers as a path that no longer exists.
		if m.homeRelay.Swap(0) != 0 {
			m.notifyChange()
		}
	}
	m.rerouteLocked()
	return nil
}

func (m *tsManager) HomeRelay() int { return int(m.homeRelay.Load()) }

// withPublicNames is named with the names of Tailscale's public DERP nodes,
// dialled through the proxy, as a relay's name is, on HTTPS alone, and kept
// whatever the bound on relays' names.
func withPublicNames(named []string) []string {
	for _, r := range tailscaleRegions() {
		for _, n := range r.Nodes {
			if !slices.Contains(named, n.HostName) {
				named = append(named, n.HostName)
			}
		}
	}
	return named
}

// isPublicName is whether name is one of Tailscale's public DERP nodes'.
func isPublicName(name string) bool {
	for _, r := range tailscaleRegions() {
		for _, n := range r.Nodes {
			if n.HostName == name {
				return true
			}
		}
	}
	return false
}

// SetPublicDERP adds Tailscale's public DERP regions to the relay set, or
// takes them out.
func (m *tsManager) SetPublicDERP(on bool) error {
	m.apply.Lock()
	defer m.apply.Unlock()
	if m.closed {
		return errors.New("conn: manager is closed")
	}
	if m.publicDERP.Swap(on) == on {
		return nil
	}
	if on {
		named := withPublicNames(slices.Clone(*m.named.Load()))
		m.named.Store(&named)
	}
	m.relayMissing.Store(false)
	m.installDERPMap(m.relays)
	if !on && len(m.relays) == 0 && m.homeRelay.Swap(0) != 0 {
		m.notifyChange()
	}
	m.rerouteLocked()
	return nil
}

// SetSaving stops, or resumes, magicsock pinging every peer it sent to in
// the last 45 s every 3 s: while saving battery a path is trusted while the
// peer's traffic arrives on it, and probed when sending finds it stale.
func (m *tsManager) SetSaving(saving bool) {
	m.silentMu.Lock()
	defer m.silentMu.Unlock()
	m.saving.Store(saving)
	m.magic.SetSilentDisco(saving)
	m.meetSoon()
}

func (m *tsManager) ReachesRelay(region int) bool {
	if region == 0 {
		return false
	}
	if region == m.HomeRelay() {
		return true
	}
	if out := m.walls.out.Load(); out != nil && (*out)[region] {
		return false
	}
	if m.magic == nil {
		return false
	}
	r := m.magic.GetLastNetcheckReport(context.Background())
	if r == nil {
		return false
	}
	_, ok := r.RegionLatency[tailcfg.DERPRegionID(region)]
	return ok
}

// publicHeld is how long a public address of this host's counts after it
// was last reported.
const publicHeld = 30 * time.Minute

// followNetworks installs the relays again where this host's networks moved,
// which order their addresses.
func (m *tsManager) followNetworks() {
	m.apply.Lock()
	defer m.apply.Unlock()
	local := Networks{Prefixes: hostNetworks(m.skip)}
	now := time.Now()
	m.epsMu.Lock()
	for _, ap := range m.localEps {
		if !isPrivateAddr(ap.Addr()) {
			m.publicSeen[ap.Addr()] = now
		}
	}
	// Held a while past the last report of them: netcheck reports a
	// public address only some rounds, and an order that came and went
	// with it would drop the home relay's connection each time. A server
	// may report any address; it moves only where a relay's own come first.
	for a, seen := range m.publicSeen {
		if now.Sub(seen) > publicHeld {
			delete(m.publicSeen, a)
			continue
		}
		local.Public = append(local.Public, a)
	}
	m.epsMu.Unlock()
	slices.SortFunc(local.Public, netip.Addr.Compare)
	if local.equal(*m.local.Load()) {
		return
	}
	if !slices.Equal(local.Prefixes, m.local.Load().Prefixes) {
		m.walls.unanswered, m.walls.asideAgain, m.walls.asideGap = 0, time.Time{}, 0
		if m.walls.stunAside.Swap(false) {
			m.logf("conn: the link changed; the STUN servers are asked again")
		}
	}
	m.local.Store(&local)
	if !m.closed && len(m.relays) > 0 {
		m.installDERPMap(m.relays)
	}
}

// watchEngine drops what magicsock says at each netcheck of a homeless node:
// that its home moves to the nearest region, which it then does not take. It
// has a connection magicsock opens to a STUN server's region dropped, at most
// once per [stunDropEvery], notes a peer the home relay says is not there, and
// has each report looked at for walls.
func (m *tsManager) watchEngine(logf logger.Logf) logger.Logf {
	return func(format string, args ...any) {
		if format == addingDERPConn {
			r, ok := tailcfg.DERPRegionID(0), len(args) == 2
			if ok {
				r, ok = args[0].(tailcfg.DERPRegionID)
			}
			if !ok {
				m.unreadLine.Do(func() { logf("conn: magicsock's new relay connections are no longer read: %q %T", format, args) })
			} else if (*m.stunRegions.Load())[r] && !m.stunDrop.Swap(true) {
				go m.dropSTUNConnSoon()
			}
		}
		if format == icmpLatencyLine || format == httpsFailedLine || format == netcheckReport {
			m.pinged.read(format, args)
		}
		if format == netcheckReport {
			m.rerouteAfterReport()
		}
		if format == derpNotHere && len(args) == 2 {
			r, rok := args[0].(tailcfg.DERPRegionID)
			short, sok := args[1].(string)
			if rok && sok {
				m.noteNotHere(r, short)
			}
		}
		if rest, ok := strings.CutPrefix(format, wgErrorPrefix); ok && !strings.HasPrefix(rest, "[v2] ") {
			s := fmt.Sprintf(rest, args...)
			m.wgError.Store(&s)
		}
		if m.homeless.Load() && strings.HasPrefix(format, homeDERPChanging) {
			return
		}
		logf(format, args...)
	}
}

// homeDERPChanging begins magicsock's line for a new home, and addingDERPConn
// is its line for a new relay connection; a test holds both to the pinned
// module's.
const (
	homeDERPChanging = "magicsock: home DERP changing"
	addingDERPConn   = "magicsock: adding connection to derp-%v for %v"
	wgErrorPrefix    = "wg: "
)

// stunDropEvery bounds how often dropSTUNConn installs the map twice, as a
// peer whose home has the STUN region's number would have each packet open
// the connection again.
const stunDropEvery = time.Second

func (m *tsManager) dropSTUNConnSoon() {
	t := time.NewTimer(time.Until(time.Unix(0, m.stunDropped.Load()).Add(stunDropEvery)))
	defer t.Stop()
	select {
	case <-m.done:
		return
	case <-t.C:
	}
	m.stunDrop.Store(false)
	m.dropSTUNConn()
	m.stunDropped.Store(time.Now().UnixNano())
}

// dropSTUNConn closes magicsock's connection to the STUN servers' region,
// which never comes up. magicsock opens it where it takes that region for a
// home, at times just after it was told it has none, and then measures again
// at each failed reconnect until it drops idle connections a minute later.
func (m *tsManager) dropSTUNConn() {
	m.apply.Lock()
	defer m.apply.Unlock()
	if m.closed || m.dm == nil {
		return
	}
	// magicsock drops the connections of a region whose definition changed.
	renamed := m.dm.Clone()
	for r := range *m.stunRegions.Load() {
		if reg := renamed.Regions[r]; reg != nil {
			reg.RegionName += " (dropped)"
		}
	}
	m.magic.SetDERPMapWithoutReSTUN(renamed)
	m.magic.SetDERPMapWithoutReSTUN(m.dm)
}

// installDERPMap renders the relays and the STUN servers as one map. The STUN
// regions are recorded first, so a report naming one is never mistaken for a
// relay to be reached through.
func (m *tsManager) installDERPMap(relays []Relay) { m.installDERPMapAsking(relays, true) }

// installDERPMapAsking is installDERPMap; ask is whether a report is asked
// for at once, as the engine does for a new map.
func (m *tsManager) installDERPMapAsking(relays []Relay, ask bool) {
	stun := m.stun
	if m.walls.stunAside.Load() {
		stun = nil
	}
	dm, stunRegions := derpMap(relays, stun, m.httpsOnly, m.walls.nameFirst, *m.local.Load(), m.publicDERP.Load())
	m.dm = dm
	m.stunRegions.Store(&stunRegions)
	scores := map[tailcfg.DERPRegionID]float64{}
	if dm != nil && dm.HomeParams != nil {
		maps.Copy(scores, dm.HomeParams.RegionScore)
	}
	m.regionScores.Store(&scores)
	relayRegions := map[tailcfg.DERPRegionID]bool{}
	if dm != nil {
		for id := range dm.Regions {
			if !stunRegions[id] {
				relayRegions[id] = true
			}
		}
	}
	m.relayRegions.Store(&relayRegions)
	m.stunOnly.Store(dm != nil && len(dm.Regions) == len(stunRegions))
	// Homeless before the map, so that it homes nowhere; homed after it, so
	// that the netcheck leaving homelessness starts measures the map.
	if m.stunOnly.Load() || m.relayMissing.Load() {
		m.followHome()
		m.setDERPMap(dm, ask)
		return
	}
	m.setDERPMap(dm, ask)
	m.followHome()
}

// setDERPMap installs dm in the engine, asking for a report at once where ask.
func (m *tsManager) setDERPMap(dm *tailcfg.DERPMap, ask bool) {
	if ask {
		m.magic.SetDERPMap(dm)
	} else {
		m.magic.SetDERPMapWithoutReSTUN(dm)
	}
}

// followReport takes the last netcheck's verdict: one that measured no relay,
// by STUN, HTTPS or ICMP alike, leaves the node without one unless the home it
// names was heard from just now ([reachesNoRelay]). A report that measured
// nothing, as the first after a link change, says nothing either way.
func (m *tsManager) followReport() {
	r := m.magic.GetLastNetcheckReport(context.Background())
	if r == nil || len(r.RegionLatency) == 0 {
		return
	}
	none := m.holdHome()
	missing := reachesNoRelay(r, *m.relayRegions.Load(), m.health.GetDERPRegionReceivedTime(r.PreferredDERP), time.Now()) || none
	if !m.relayMissing.Swap(missing) && missing {
		m.relayLost.Add(1)
	}
	m.followHome()
	if missing {
		// A report differing only in what it measured is not passed on,
		// and the one that measures a relay must be.
		m.magic.ResetNetInfoLast()
	}
}

// reachesNoRelay reports whether r names a home outside relays, or one not
// heard from within [netcheck.PreferredDERPFrameTime] of now while it measured
// none of them: the engine keeps a home it heard from up to two minutes ago.
func reachesNoRelay(r *netcheck.Report, relays map[tailcfg.DERPRegionID]bool, heard time.Time, now time.Time) bool {
	if !relays[r.PreferredDERP] {
		return true
	}
	if now.Sub(heard) < netcheck.PreferredDERPFrameTime {
		return false
	}
	return !slices.ContainsFunc(slices.Collect(maps.Keys(r.RegionLatency)),
		func(id tailcfg.DERPRegionID) bool { return relays[id] })
}

// followHome tells the engine whether it has a home to take. With no relay
// it reaches, the engine keeps reconnecting to a dead home for up to two
// minutes.
func (m *tsManager) followHome() {
	m.homeMu.Lock()
	defer m.homeMu.Unlock()
	homeless := m.stunOnly.Load() || m.relayMissing.Load()
	if m.homeless.Swap(homeless) != homeless {
		m.magic.SetHomeless(homeless)
		if !homeless {
			select {
			case m.homed <- struct{}{}:
			default:
			}
		}
	}
}

// stunEvery is how often a homeless node asks STUN while its tunnels carry
// traffic, as the engine does for a node with a home; one whose relays went
// unreached asks from relayRetryFirst apart up to relayRetryMost, saving or
// idle as well: homeless, the engine neither keeps reconnecting to a relay
// nor measures again by itself, and a node with relays and no home is
// reached by none.
const (
	stunEvery       = 25 * time.Second
	relayRetryFirst = 25 * time.Second
	relayRetryMost  = 10 * time.Minute
	homedAgain      = netcheck.ReportTimeout + time.Second
)

// stunWhileHomeless asks STUN every [stunEvery] while homeless, active and
// not saving battery, which the engine stops doing for a homeless node: an
// idle one asks again once traffic resumes or the network changes. A peer's
// probes keep it active. Once homed again it asks once more after
// [homedAgain], since magicsock's SetHomeless update races its queue and may
// fail or report before the relays, and has its NetInfo passed on, as one from
// before the return may be taken after the home's; saving, that is one
// netcheck per return.
func (m *tsManager) stunWhileHomeless() {
	defer m.warm.Done()
	t := time.NewTicker(stunEvery)
	defer t.Stop()
	again := time.NewTimer(homedAgain)
	again.Stop()
	defer again.Stop()
	gap := relayRetryFirst
	var retryAt time.Time
	lost := m.relayLost.Load()
	for {
		select {
		case <-m.done:
			return
		case <-m.homed:
			again.Reset(homedAgain)
			continue
		case <-again.C:
			m.magic.ResetNetInfoLast()
			m.magic.ReSTUN("juist-homed")
			continue
		case <-t.C:
		}
		if l := m.relayLost.Load(); l != lost {
			lost, gap, retryAt = l, relayRetryFirst, time.Time{}
		}
		switch now := time.Now(); {
		case m.relayMissing.Load() && !m.stunOnly.Load():
			// Half a tick early: the tick a gap later is the one meant.
			if now.Before(retryAt.Add(-stunEvery / 2)) {
				continue
			}
			m.magic.ReSTUN("juist-relay-unreached")
			retryAt, gap = now.Add(gap), min(2*gap, relayRetryMost)
		case m.homeless.Load() && !m.saving.Load() && m.tun.IdleDuration() < 45*time.Second:
			m.magic.ReSTUN("juist-homeless")
			fallthrough
		default:
			gap, retryAt = relayRetryFirst, time.Time{}
		}
	}
}

func (m *tsManager) LocalEndpoints() []netip.AddrPort {
	m.epsMu.Lock()
	defer m.epsMu.Unlock()
	return slices.Clone(m.localEps)
}

// onStatus records the endpoint set the data plane believes this node is
// reachable at. Without a relay it is empty: magicsock reports no endpoints of
// its own with neither a STUN result nor a DERP map, which is why the
// announcement is built from an interface scan as well and these are added to
// it rather than substituted for it.
func (m *tsManager) onStatus(st *wgengine.Status, err error) {
	if err != nil || st == nil {
		return
	}
	eps := make([]netip.AddrPort, 0, len(st.LocalAddrs))
	for _, e := range st.LocalAddrs {
		ap := e.Addr
		if !ap.IsValid() || ap.Port() == 0 {
			continue
		}
		eps = append(eps, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	slices.SortFunc(eps, func(a, b netip.AddrPort) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return int(a.Port()) - int(b.Port())
	})
	eps = slices.Compact(eps)
	mapped := portMapped(st.LocalAddrs)
	m.mapped.Store(&mapped)

	m.epsMu.Lock()
	changed := !slices.Equal(m.localEps, eps)
	m.localEps = eps
	m.epsMu.Unlock()
	if changed {
		m.notifyChange()
		// The public addresses among them say which relays share a site.
		go m.followNetworks()
	}
}

// measuredOrHeld reports whether home is the one already announced or one
// the last report measured: a report that measured no relay leaves the
// engine to pick one by its number.
func (m *tsManager) measuredOrHeld(home int) bool {
	return measuredOrHeld(home, int(m.homeRelay.Load()), m.magic.GetLastNetcheckReport(context.Background()))
}

func measuredOrHeld(home, held int, r *netcheck.Report) bool {
	if home == held {
		return true
	}
	if r == nil {
		return false
	}
	_, ok := r.RegionLatency[tailcfg.DERPRegionID(home)]
	return ok
}

// onNetInfo records the relay region the data plane chose for itself.
func (m *tsManager) onNetInfo(ni *tailcfg.NetInfo) {
	if ni == nil {
		return
	}
	stunRegions := *m.stunRegions.Load()
	if len(stunRegions) > 0 || m.walls.stunAside.Load() {
		m.followReport()
	}
	home := ni.PreferredDERP
	if !m.measuredOrHeld(int(home)) || m.pinged.lastAlone()[int(home)] {
		// The engine's pick where it measured none but by ICMP, which peers
		// would send to in vain. The report that measures it names the
		// same home, which the engine passes on only where told to.
		home = 0
		m.magic.ResetNetInfoLast()
	}
	if !(*m.relayRegions.Load())[home] || m.homeless.Load() {
		// Nearest, but nothing to be reached through; or left.
		home = 0
	}
	if m.homeRelay.Swap(int64(home)) != int64(home) {
		m.notifyChange()
		m.meetSoon()
	}
	m.reroute()
}
