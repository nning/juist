package conn

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/health"
	"tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/types/key"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/router"
	"tailscale.com/wgengine/wgcfg"
)

// The tests in this file assert behaviour of the pinned Tailscale module that
// this package depends on and nothing else checks. A failure after an upgrade
// names an assumption to revisit; see docs/07-embedding-notes.md, "Upgrading
// the pinned Tailscale".

// upstreamSource reads a file of the tailscale.com module this build uses.
func upstreamSource(t *testing.T, rel string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("reads the pinned module's source, which a host without Go has not")
	}
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "tailscale.com").Output()
	if err != nil {
		t.Fatalf("locating the tailscale.com module: %v", err)
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		t.Skip("reads the pinned module's source, which a test run outside the module has not")
	}
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatalf("reading upstream %s: %v", rel, err)
	}
	return string(b)
}

// magicsock moves its home relay only while the health tracker says a map
// poll is open, which conn sets for good. Under test magicsock skips the
// check, so only its source can show it is still made.
func TestUpstreamHomeRelayWaitsForAMapPoll(t *testing.T) {
	src := upstreamSource(t, "wgengine/magicsock/derp.go")
	if !strings.Contains(src, "connectedToControl = c.health.GetInPollNetMap()") {
		t.Fatal("magicsock no longer gates a home relay change on GetInPollNetMap; " +
			"conn's GotStreamedMapResponse may be unneeded, or no longer enough")
	}
}

// flakyRouter fails Set while fail is true, and records what it took.
type flakyRouter struct {
	mu   sync.Mutex
	fail bool
	took []*router.Config
}

func (r *flakyRouter) Up() error { return nil }
func (r *flakyRouter) Set(c *router.Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c != nil && r.fail {
		return errors.New("router: netlink is busy")
	}
	if c != nil {
		r.took = append(r.took, c)
	}
	return nil
}
func (r *flakyRouter) Close() error { return nil }

func (r *flakyRouter) set(fail bool) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fail = fail
	return len(r.took)
}

// newRouterEngine starts a real engine on r, listening where the OS picks.
func newRouterEngine(t *testing.T, r router.Router) wgengine.Engine {
	t.Helper()
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	eng, err := wgengine.NewUserspaceEngine(t.Logf, wgengine.Config{
		Router:        r,
		EventBus:      bus,
		Metrics:       new(usermetric.Registry),
		HealthTracker: new(health.Tracker),
	})
	if err != nil {
		t.Fatalf("starting the engine: %v", err)
	}
	t.Cleanup(eng.Close)
	return eng
}

// The real engine records a router config before programming it, so after a
// failure it does not hand the same config to the router again: it reports
// ErrNoChanges, or nothing at all where something else moved, such as the
// listen port of an engine that was given none.
func TestUpstreamEngineSkipsARouterItFailedToProgram(t *testing.T) {
	r := &flakyRouter{fail: true}
	eng := newRouterEngine(t, r)
	nk := key.NewNode()
	wg := &wgcfg.Config{PrivateKey: nk, Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")}}
	rt := &router.Config{LocalAddrs: wg.Addresses}
	if err := eng.Reconfig(wg, rt, &dns.Config{}); err == nil || errors.Is(err, wgengine.ErrNoChanges) {
		t.Fatalf("a failing router gave %v", err)
	}
	before := r.set(false)
	err := eng.Reconfig(wg, rt, &dns.Config{})
	if err != nil && !errors.Is(err, wgengine.ErrNoChanges) {
		t.Fatalf("the same config again: %v", err)
	}
	if r.set(false) != before {
		t.Fatal("the engine retried a config its router failed; reconfig's forced retry may be unneeded")
	}
}

// And reconfig reaches the router anyway, whatever the engine answers.
func TestReconfigReprogramsAFailedRouterOnTheRealEngine(t *testing.T) {
	r := &flakyRouter{fail: true}
	m := &tsManager{logf: t.Logf, eng: newRouterEngine(t, r), osRouter: r,
		self: Self{ID: 1, NodeKey: key.NewNode(), Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")}}}
	m.state.Store(&peerState{})
	if err := m.reconfig(); err == nil {
		t.Fatal("a failing router did not surface an error")
	}
	before := r.set(false)
	if err := m.reconfig(); err != nil {
		t.Fatalf("the retry failed: %v", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.took) == before {
		t.Fatal("the retry never reached the router: the host keeps the routes it had when it failed")
	}
	if last := r.took[len(r.took)-1]; !samePrefixSet(last.LocalAddrs, m.self.Addrs) {
		t.Fatalf("the router ended at %v, want %v", last.LocalAddrs, m.self.Addrs)
	}
	// Never by an empty config, which takes every address and route off
	// the device for a call.
	for _, c := range r.took {
		if len(c.LocalAddrs) == 0 {
			t.Fatal("the retry handed the router an empty config")
		}
	}
}

// HTTPS alone rests on magicsock sending no UDP once SetOnlyTCP443 is set:
// disco and netcheck's sends refuse, a peer's UDP path is taken only from a
// pong to a ping that was sent, or from a peer relay the self node's
// capability turns off, and netcheck measures relays over HTTPS alone.
func TestUpstreamOnlyTCP443SendsNoUDP(t *testing.T) {
	for file, wants := range map[string][]string{
		"wgengine/magicsock/magicsock.go": {
			"func (c *Conn) sendUDPStd(addr netip.AddrPort, b []byte) (sent bool, err error) {\n\tif c.onlyTCP443.Load() {\n\t\treturn false, nil",
			"if !hasUDPTransport || c.onlyTCP443.Load() {\n\t\treturn 0, errors.ErrUnsupported",
			"!self.HasCap(nodecap.OnlyTCP443)",
			"OnlyTCP443:          c.onlyTCP443.Load(),",
		},
		"wgengine/magicsock/endpoint.go": {
			"de.setBestAddrLocked(thisPong)",
			"determined maybeBest is functional via [disco.Pong] reception",
		},
		"net/netcheck/netcheck.go": {
			"if buildfeatures.HasNATTraversal && (opts == nil || !opts.OnlyTCP443) {\n\t\tplan = makeProbePlan",
			`"https://"+node.HostName+"/derp/latency-check"`,
		},
	} {
		src := upstreamSource(t, file)
		for _, want := range wants {
			if !strings.Contains(src, want) {
				t.Errorf("%s no longer holds %q", file, want)
			}
		}
		// Two set it, from a pong and from a peer relay, and two clear it.
		if n := strings.Count(src, "de.setBestAddrLocked("); file == "wgengine/magicsock/endpoint.go" && n != 4 {
			t.Errorf("%s sets a peer's UDP path in %d places, not the 4 read for HTTPS alone", file, n)
		}
	}
}

// A relay's name on 443 rests on derphttp dialling a node's DERPPort, at its
// host name resolved in DNS where an address is left empty, verifying a node
// with no CertName by WebPKI against that name, and asking the proxy hook,
// with the name, for each dial.
func TestUpstreamANamedNodeIsDialledByNameThroughTheProxy(t *testing.T) {
	src := upstreamSource(t, "derp/derphttp/derphttp_client.go")
	for _, want := range []string{
		"if proxyFromEnv, ok := feature.HookProxyFromEnvironment.GetOk(); ok {",
		"Host:   c.tlsServerName(n),",
		"if n.DERPPort != 0 {\n\t\t\t\tport = fmt.Sprint(n.DERPPort)",
		"func shouldDialProto(s string, pred func(netip.Addr) bool) bool {\n\tif s == \"\" {\n\t\treturn true",
		"dst := cmp.Or(dstPrimary, n.HostName)",
		"tlsConf.ServerName = c.tlsServerName(node)",
		"if node.CertName != \"\" {",
		"if getAuthHeader, ok := feature.HookProxyGetAuthHeader.GetOk(); ok {",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("derphttp no longer holds %q", want)
		}
	}
}

// Nothing in juistd probes for captive portals, which would send outside TLS
// on 443 whatever magicsock is told, and the port mapper is conn's own hook,
// which HTTPS alone turns off (TestPortMapperSendsNothingOnHTTPSAlone).
func TestUpstreamNoCaptivePortalOrOtherPortMapperIsLinked(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("lists the build's packages, which a host without Go cannot")
	}
	out, err := exec.Command("go", "list", "-deps", "github.com/nning/juist/cmd/juistd").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range strings.Fields(string(out)) {
		if p == "tailscale.com/feature/portmapper" ||
			strings.HasPrefix(p, "tailscale.com/feature/captiveportal") || p == "tailscale.com/net/captivedetection" {
			t.Errorf("juistd links %s", p)
		}
	}
}

// The engine's lines conn reads still read so, and SetHomeless(false) still
// starts its endpoint update beside ReSTUN's queue, which the netcheck after
// a return home makes up for: an upgrade that changes either fails here.
func TestUpstreamLinesAndTheHomelessUpdate(t *testing.T) {
	for _, c := range []struct{ rel, want string }{
		{"wgengine/magicsock/derp.go", `"` + homeDERPChanging + ` `},
		{"wgengine/magicsock/derp.go", `c.logf("` + addingDERPConn + `", regionID, why)`},
		{"wgengine/magicsock/derp.go", `func (c *Conn) derpWriteChanForRegion(regionID tailcfg.DERPRegionID, `},
		{"wgengine/magicsock/magicsock.go", `go c.updateEndpoints("set-homeless-disabled")`},
		{"wgengine/magicsock/derp.go", `c.logf("` + derpNotHere + `",` + "\n\t\t\t\t\tregionID, key.NodePublic(m.Peer).ShortString())"},
		{"wgengine/magicsock/derp.go", `func (c *Conn) runDerpReader(ctx context.Context, regionID tailcfg.DERPRegionID, `},
		{"net/netcheck/netcheck.go", `c.logf("[v1] report: %v"`},
		{"wgengine/magicsock/magicsock.go", `Logf:                logger.WithPrefix(c.logf, "netcheck: "),`},
		// What meetEvery keeps a connection to a walled peer's home under.
		{"wgengine/magicsock/derp.go", "derpInactiveCleanupTime = 60 * time.Second"},
		{"wgengine/magicsock/derp.go", "derpCleanStaleInterval = 15 * time.Second"},
		// What it keeps it by: a relay answers no packet for no client but disco.
		{"derp/derpserver/derpserver.go", "if disco.LooksLikeDiscoWrapper(contents) != true {\n\t\treturn\n\t}"},
		// What a relay reached by ICMP alone is read from, and what holds
		// netcheck at another.
		{"net/netcheck/netcheck.go", `c.logf("[v1] ICMP latency of %v (%d): %v", reg.RegionCode, reg.RegionID, d)`},
		{"net/netcheck/netcheck.go", `c.logf("[v1] netcheck: measuring HTTPS latency of %v (%d): %v", reg.RegionCode, reg.RegionID, err)`},
		{"net/netcheck/netcheck.go", "if haveLatencySample || recentActivity {\n\t\t\tr.PreferredDERP = c.ForcePreferredDERP"},
		{"tailcfg/derpmap.go", "\tRegionID DERPRegionID\n"},
		// What watchLost waits for and reads the reason of.
		{"wgengine/wglog/wglog.go", `const prefix = "` + wgErrorPrefix + `"`},
		{"wgengine/wglog/wglog.go", "Errorf:   logger.WithPrefix(wrapper, prefix),"},
		{"wgengine/userspace.go", "if !closing {\n\t\t\t\te.logf(\"Closing the engine because the WireGuard device has been closed...\")\n\t\t\t\te.Close()"},
		// What TestWalledNodesMeetAtAHome counts a walled peer's pings by.
		{"wgengine/magicsock/magicsock.go", `c.dlogf("[v1] magicsock: disco: %v<-%v (%v, %v)  got ping tx=%x padding=%v"`},
	} {
		if !strings.Contains(upstreamSource(t, c.rel), c.want) {
			t.Errorf("%s no longer holds %s", c.rel, c.want)
		}
	}
}

// No peer takes the engine's hybrid handshake: its retries carry a type bit
// older builds drop and go through the home relay beside a direct path.
func TestNoHandshakeIsHybrid(t *testing.T) {
	a := newNode(t, 1, "100.64.0.1/32", "fd7a:115c:a1e0::1/128")
	b := newNode(t, 2, "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	if err := a.mgr.SetPeers([]Peer{b.peer()}); err != nil {
		t.Fatal(err)
	}
	if err := b.mgr.SetPeers([]Peer{a.peer()}); err != nil {
		t.Fatal(err)
	}
	const plain = "wireguard_message_initiation_tx_attempt_initial"
	hybrid := []string{"wireguard_message_hybrid_initiation_tx_attempt_initial",
		"wireguard_message_hybrid_initiation_tx_attempt_retry", "wireguard_message_hybrid_response_tx_attempt"}
	counts := func() map[string]int64 {
		c := map[string]int64{}
		for _, mt := range clientmetric.Metrics() {
			c[mt.Name()] = mt.Value()
		}
		for _, n := range append(hybrid, plain) {
			if _, ok := c[n]; !ok {
				t.Fatalf("no metric %s", n)
			}
		}
		return c
	}
	before := counts()
	if _, ok := pingUntil(t, a, b.pingAddr(), 30*time.Second); !ok {
		t.Fatal("a could not ping b")
	}
	after := counts()
	for _, n := range hybrid {
		if after[n] != 0 {
			t.Errorf("%s = %d", n, after[n])
		}
	}
	if after[plain] == before[plain] && !t.Failed() {
		t.Error("no handshake counted")
	}
}

// A SOCKS proxy in the environment takes no relay's connection, with the
// host's namespace control on or off.
func TestAnEnvironmentsSOCKSProxyTakesNoRelay(t *testing.T) {
	if os.Getenv("JUIST_TEST_ALL_PROXY") == "" {
		cmd := exec.Command(os.Args[0], "-test.run", "^TestAnEnvironmentsSOCKSProxyTakesNoRelay$", "-test.count", "1", "-test.v")
		cmd.Env = append(os.Environ(), "JUIST_TEST_ALL_PROXY=1", "ALL_PROXY=socks5://127.0.0.1:1", "all_proxy=socks5://127.0.0.1:1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	IgnoreEnvironmentSOCKS()
	for _, on := range []bool{true, false} {
		netns.SetEnabled(on)
		if netns.IsSOCKSDialer(netns.NewDialer(t.Logf, netmon.NewStatic())) {
			t.Errorf("namespace control %v: a relay is dialled through ALL_PROXY", on)
		}
	}
}
