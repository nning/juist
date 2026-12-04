package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/netmon"

	"github.com/nning/juist/conn"
	"github.com/nning/juist/daemon"
	"github.com/nning/juist/internal/keys"
	"github.com/nning/juist/ipc"
	"github.com/nning/juist/types"
)

// fakePlatform seals by reversing and prefixing, which is enough to tell a
// sealed file from a plain one, and logs to the test.
type fakePlatform struct {
	t  *testing.T
	mu sync.Mutex
	// opened counts what was opened.
	opened int
}

func (p *fakePlatform) Protect(int32) bool              { return true }
func (p *fakePlatform) Establish(string) (int32, error) { return -1, errors.New("no VPN in tests") }
func (p *fakePlatform) Interfaces() (string, error)     { return `[]`, nil }
func (p *fakePlatform) Log(line string)                 { p.t.Log(line) }
func (p *fakePlatform) Seal(plain []byte) ([]byte, error) {
	return append([]byte("sealed:"), rev(plain)...), nil
}
func (p *fakePlatform) Open(sealed []byte) ([]byte, error) {
	rest, ok := bytes.CutPrefix(sealed, []byte("sealed:"))
	if !ok {
		return nil, errors.New("not sealed here")
	}
	p.mu.Lock()
	p.opened++
	p.mu.Unlock()
	return rev(rest), nil
}

func rev(b []byte) []byte {
	out := slices.Clone(b)
	slices.Reverse(out)
	return out
}

// statusOf is slot 0's view.
func statusOf(t *testing.T, c *Core) view {
	t.Helper()
	vs := statusesOf(t, c)
	if len(vs) == 0 || vs[0].Slot != 0 {
		t.Fatalf("no view of slot 0: %+v", vs)
	}
	return vs[0].view
}

func statusesOf(t *testing.T, c *Core) []slotView {
	t.Helper()
	s, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	var vs []slotView
	if err := json.Unmarshal([]byte(s), &vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

func TestACoreKeepsItsKeysSealedAcrossRestarts(t *testing.T) {
	t.Cleanup(func() { keys.SealWith(nil) })
	home := filepath.Join(t.TempDir(), "juist")
	p := &fakePlatform{t: t}
	c, err := Start(home, p)
	if err != nil {
		t.Fatal(err)
	}
	v := statusOf(t, c)
	c.Close()
	if v.State != "none" || !strings.HasPrefix(v.Self.Identity, "nid:") {
		t.Errorf("a fresh core: %+v", v)
	}
	raw, err := os.ReadFile(filepath.Join(home, keys.NodeKeysFile))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(keys.IdentityTag)) || !bytes.Contains(raw, []byte(keys.SealedTag)) {
		t.Fatalf("the device's keys on disk:\n%s", raw)
	}

	c, err = Start(home, p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if second, err := Start(t.TempDir(), &fakePlatform{t: t}); err == nil {
		second.Close()
		t.Error("a second core started beside the first, and took its hooks")
	}
	if again := statusOf(t, c); again.Self.Identity != v.Self.Identity || p.opened == 0 {
		t.Errorf("restarted as %s, opened %d times; was %s", again.Self.Identity, p.opened, v.Self.Identity)
	}
	if _, err := c.Ping(0, v.Self.Identity); err == nil {
		t.Error("pinged outside any network")
	}
	if _, err := c.Ping(1, v.Self.Identity); err == nil {
		t.Error("pinged through a slot no network is in")
	}
	if _, err := c.Join("7-nonsense", "phone", nil); err == nil {
		t.Error("joined by a code of words no code holds")
	}
}

// closingPlatform counts the calls on it once closed.
type closingPlatform struct {
	*fakePlatform
	closed atomic.Bool
	late   atomic.Int32
}

func (p *closingPlatform) called() {
	if p.closed.Load() {
		p.late.Add(1)
	}
}

func (p *closingPlatform) Protect(fd int32) bool { p.called(); return p.fakePlatform.Protect(fd) }
func (p *closingPlatform) Interfaces() (string, error) {
	p.called()
	return p.fakePlatform.Interfaces()
}
func (p *closingPlatform) Seal(b []byte) ([]byte, error) { p.called(); return p.fakePlatform.Seal(b) }
func (p *closingPlatform) Open(b []byte) ([]byte, error) { p.called(); return p.fakePlatform.Open(b) }

// No process-wide hook calls a closed core's platform, and no key is written
// unsealed once it is closed.
func TestAClosedCoreLeavesNoHookOnItsPlatform(t *testing.T) {
	t.Cleanup(func() { keys.SealWith(nil) })
	p := &closingPlatform{fakePlatform: &fakePlatform{t: t}}
	c, err := Start(filepath.Join(t.TempDir(), "juist"), p)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	p.closed.Store(true)
	path := filepath.Join(t.TempDir(), "secret")
	if err := keys.WriteSecret(path, []string{"key material"}); err == nil {
		t.Error("a key was written with no core to seal it")
	}
	_, _ = netmon.GetInterfaceList()
	if n := p.late.Load(); n > 0 {
		t.Errorf("the closed platform was called %d times", n)
	}
}

func TestCompleteWordOffersTheWordsOfItsPlace(t *testing.T) {
	// drumbeat is a two-syllable word, which only even places hold.
	if got := CompleteWord("Drum", 0); got != "drumbeat" {
		t.Errorf("completing drum at 0: %q", got)
	}
	if got := CompleteWord("drum", 1); got != "" {
		t.Errorf("completing drum at 1: %q", got)
	}
	if got := CompleteWord("Adroitness", 1); got != "adroitness" {
		t.Errorf("completing a whole word: %q", got)
	}
	if got := strings.Split(CompleteWord("a", 1), "\n"); len(got) != maxCompletions {
		t.Errorf("completing a at 1: %d words, want %d", len(got), maxCompletions)
	}
	for _, pos := range []int{-1, 3} {
		if got := CompleteWord("a", pos); got != "" {
			t.Errorf("completing at %d: %q", pos, got)
		}
	}
}

func TestCheckInviteSaysWhatIsWrong(t *testing.T) {
	if msg := CheckInvite("42-drumbeat-tolerance-glucose"); msg != "" {
		t.Errorf("a valid code: %s", msg)
	}
	if msg := CheckInvite("42-tolerance-drumbeat-glucose"); !strings.Contains(msg, "wrong place") {
		t.Errorf("two words swapped: %q", msg)
	}
}

func TestInterfacesAreReadAsAndroidListsThem(t *testing.T) {
	list, err := parseInterfaces(`[{"name":"wlan0","index":30,"mtu":1500,"up":true,"multicast":true,
		"addrs":["192.168.1.5/24","fe80::1/64","nonsense"]},{"name":"lo","index":1,"up":true,"loopback":true}]`)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || !list[0].IsUp() || list[0].Index != 30 || !list[1].IsLoopback() {
		t.Fatalf("interfaces: %+v", list)
	}
	addrs, _ := list[0].Addrs()
	if len(addrs) != 2 || addrs[0].String() != "192.168.1.5/24" || addrs[1].String() != "fe80::1/64" {
		t.Errorf("wlan0's addresses: %v", addrs)
	}
}

func identity(b byte) types.Identity {
	var id types.Identity
	id[0] = b
	return id
}

// sampleStatus is a device in a network of five: one member reached
// directly, one through a relay, one being looked for, one not heard from.
func sampleStatus() *ipc.Status {
	self, a, b, c, d := identity(1), identity(2), identity(3), identity(4), identity(5)
	s := &ipc.Status{Self: self, InNetwork: true, Waiting: 2,
		Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32"), netip.MustParsePrefix("fd00::5/128")},
		Derived: ipc.Derived{NetworkName: "home", SelfName: "phone", Members: 5, Peers: 3, Unreachable: 1,
			Silent: []string{"dora"}, LeaseSigners: 1, Vouchers: 1, Vouching: 1, FreshSince: 100, FreshUntil: 200,
			RelayCapable: 1, PublicDERP: true, Schema: 22, Epoch: 3, Builds: []ipc.Build{{Identity: a, Schema: 22}},
			Subnets: &ipc.Subnets{Routes: []ipc.SubnetRoute{{Prefix: netip.MustParsePrefix("192.168.7.0/24"), Router: a,
				Name: "anna", InUse: true}}},
			Devices: []ipc.Device{
				{Identity: self, Name: "phone", V4: "10.0.0.5"},
				{Identity: c, Name: "cleo"}, {Identity: a, Name: "anna", Roles: []types.Role{"admin"},
					Published: []string{"wiki.example.org", "game.example.org:25565"}, Members: []string{"wiki.example.org"},
					Names: []string{"anna.example.org"}, Subnets: []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")}},
				{Identity: b, Name: "bert"}, {Identity: d, Name: "dora"},
			}},
		Tunnels: ipc.Tunnels{TunnelsChecked: true, TunnelsLive: 2, TunnelsDown: []string{"cleo"}, ReachChecked: 150,
			Seeking: []string{"cleo"},
			Reach: []ipc.PeerReach{{Identity: a, Live: true, Direct: true}, {Identity: b, Live: true, Relay: "anna"},
				{Identity: c, Seeking: true, Since: 140}},
			Underlay: &ipc.Underlay{UDP: true, IPv4: true, IPv6: true, Mapping: true, Offered: []string{"UPnP"},
				Mapped: "203.0.113.7:41641"}},
	}
	s.Names = &ipc.Names{Domain: "home.juist", Resolved: true}
	return s
}

// The view names the phone's own names and the public names pointed at
// other members, and says, as juist health does, why
// the network's are not resolved, Private DNS by its host, and each name for
// members alone out of reach then.
func TestTheViewSaysWhyNamesAreNotResolved(t *testing.T) {
	s := sampleStatus()
	s.Names.Overrides = []ipc.NameOverride{{Name: "phone.example.org", Device: "phone"}, {Name: "www.example.org", Device: "anna"}}
	v := viewOf(s, "dns.google")
	if v.Names == nil || !v.Names.Resolved || !slices.Equal(v.Names.Own, []string{"phone.home.juist", "phone.example.org"}) ||
		!slices.Equal(v.Names.Public, []publicName{{Name: "www.example.org", Member: "anna"}}) {
		t.Errorf("names %+v", v.Names)
	}
	kinds := func(v view) []string {
		var out []string
		for _, a := range v.Alarms {
			if a.Kind == "privateDns" || a.Kind == "names" || a.Kind == "forMembers" {
				out = append(out, a.Kind+":"+a.Severity+":"+strings.Join(a.Names, ",")+":"+a.Text)
			}
		}
		return out
	}
	if got := kinds(v); len(got) != 0 {
		t.Errorf("resolved, alarms %v", got)
	}
	s.Names = &ipc.Names{Domain: "home.juist", Not: daemon.PrivateDNSNot("dns.google"), ForMembers: []string{"wiki.example.org"}}
	want := []string{"privateDns:warn:dns.google:", "forMembers:warn:wiki.example.org:"}
	if got := kinds(viewOf(s, "dns.google")); !slices.Equal(got, want) {
		t.Errorf("Private DNS: alarms %v, want %v", got, want)
	}
	s.Names.Not = "the VPN is not up"
	want = []string{"names:warn::the VPN is not up", "forMembers:warn:wiki.example.org:"}
	if got := kinds(viewOf(s, "")); !slices.Equal(got, want) {
		t.Errorf("not resolved: alarms %v, want %v", got, want)
	}
}

func TestTheViewOffersTheExitNodes(t *testing.T) {
	s := sampleStatus()
	if v := viewOf(s, ""); v.Exit != nil {
		t.Errorf("an exit node offered where none is: %+v", v.Exit)
	}
	anna := s.Devices[2].Identity
	s.Exit = &ipc.Exit{Offering: []types.Identity{anna}}
	v := viewOf(s, "")
	if v.Exit == nil || len(v.Exit.Offering) != 1 || v.Exit.Offering[0].Name != "anna" || v.Exit.Node != "" {
		t.Fatalf("exit nodes on offer: %+v", v.Exit)
	}
	s.Exit = &ipc.Exit{Node: anna, Name: "anna", Refused: "the exit node does not answer"}
	if v := viewOf(s, ""); v.Exit == nil || v.Exit.Name != "anna" || v.Exit.Refused == "" {
		t.Errorf("an exit node chosen and refused: %+v", v.Exit)
	}
}

func TestTheViewJudgesAsJuistStatusDoes(t *testing.T) {
	s := sampleStatus()
	v := viewOf(s, "")
	if v.State != "connected" || v.Self.Name != "phone" || v.Self.V4 != "10.0.0.5" || v.Self.V6 != "fd00::5" ||
		v.Fresh.State != "fresh" {
		t.Errorf("view: %+v", v)
	}
	var got []string
	for _, m := range v.Members {
		got = append(got, m.Name+":"+m.Reach)
	}
	if want := []string{"anna:direct", "bert:relay", "cleo:sought", "dora:silent"}; !slices.Equal(got, want) {
		t.Errorf("members %v, want %v", got, want)
	}
	if v.Tunnels != (tunnels{Live: 2, Total: 3, Checked: 150}) {
		t.Errorf("tunnels %+v", v.Tunnels)
	}
	var kinds []string
	for _, a := range v.Alarms {
		kinds = append(kinds, a.Kind)
	}
	// A member that does not answer is the normal case, not a note: cleo is sought.
	if want := []string{"silent"}; !slices.Equal(kinds, want) {
		t.Errorf("alarms %v, want %v", kinds, want)
	}

	s.Stale, s.Alarm = true, "two heads"
	if v := viewOf(s, ""); v.State != "disconnected" || v.Fresh.State != "stale" || v.Alarms[0].Kind != "fork" {
		t.Errorf("with a fork alarm: %+v", v)
	}
	s.Alarm = ""
	if v := viewOf(s, ""); v.State != "limited" {
		t.Errorf("stale: %s", v.State)
	}
	s.NotMember = true
	if v := viewOf(s, ""); v.State != "removed" {
		t.Errorf("removed: %s", v.State)
	}
	s.Disabled, s.StartError = "IY5WHNAM5UBB", "the mesh did not start"
	if v := viewOf(s, ""); v.State != "disabled" {
		t.Errorf("disabled: %s", v.State)
	}
}

// A device on an older juist reads as outdated, and the alarms name it, and
// a device on a newer one this device cannot follow.
func TestTheViewNamesWhoNeedsAnUpdate(t *testing.T) {
	s := sampleStatus()
	s.Reach[0].Outdated = true
	s.Outdated, s.SyncNewer, s.OlderBuild = []string{"anna"}, []string{"bert"}, []string{"carl"}
	v := viewOf(s, "")
	if v.Members[0].Name != "anna" || v.Members[0].Reach != "outdated" {
		t.Errorf("members %+v", v.Members)
	}
	var kinds []string
	for _, a := range v.Alarms {
		kinds = append(kinds, a.Kind+":"+strings.Join(a.Names, ","))
	}
	if !slices.Contains(kinds, "outdated:anna") || !slices.Contains(kinds, "newer:bert") || !slices.Contains(kinds, "older:carl") {
		t.Errorf("alarms %v", kinds)
	}
}

// The app reads what viewOf writes; android/app's unit tests read this file
// too, so the two sides cannot drift apart unnoticed. JUIST_UPDATE_GOLDEN=1
// writes it anew.
func TestTheViewIsWhatTheAppReads(t *testing.T) {
	s := sampleStatus()
	s.EpochError = "no wrap for this device"
	s.Names.Accepted = true
	s.Names.Overrides = []ipc.NameOverride{{Name: "rss.example.org", Device: "anna", Not: "anna is not reachable"}}
	got, err := json.MarshalIndent(viewOf(s, ""), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join("testdata", "view.json")
	if os.Getenv("JUIST_UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the view is now\n%s\nnot %s; if the app reads it, JUIST_UPDATE_GOLDEN=1 and update android/app too", got, path)
	}
}

// recordingPlatform keeps what the core establishes the VPN with.
type recordingPlatform struct {
	fakePlatform
	established []string
}

func (p *recordingPlatform) Establish(config string) (int32, error) {
	p.established = append(p.established, config)
	return -1, nil
}

// The app brings the VPN up with what Establish hands it, its DNS and search
// domains, and through an exit node its routes too; android/app's unit tests
// read this file, so that a field the app no longer finds, as the DNS
// servers, fails a test rather than leaking lookups past the tunnel. JUIST_UPDATE_GOLDEN=1 writes
// it anew.
func TestTheVPNConfigIsWhatTheAppReads(t *testing.T) {
	p := &recordingPlatform{fakePlatform: fakePlatform{t: t}}
	_, err := vpn{p: p}.Establish(conn.VPNConfig{
		Addrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.7/32"), netip.MustParsePrefix("fd00:1:2::7/128")},
		Routes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd00:1:2::/48"),
			netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/2"), netip.MustParsePrefix("2000::/3")},
		DNS:      []netip.Addr{netip.MustParseAddr("fd00:1:2::53")},
		Search:   []string{"home.juist", "lan"},
		MTU:      1280,
		Internet: true,
	})
	if err == nil || len(p.established) != 1 {
		t.Fatalf("established %q, %v", p.established, err)
	}
	got := []byte(p.established[0] + "\n")
	path := filepath.Join("testdata", "establish.json")
	if os.Getenv("JUIST_UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the VPN's config is now\n%s\nnot %s; if the app reads it, JUIST_UPDATE_GOLDEN=1 and update android/app too", got, path)
	}
}

func TestTheViewWarnsBeforeFreshnessEnds(t *testing.T) {
	s := sampleStatus()
	now := time.Now().Unix()
	s.FreshSince, s.FreshUntil = now-30*3600, now+18*3600
	v := viewOf(s, "")
	i := slices.IndexFunc(v.Alarms, func(a alarm) bool { return a.Kind == "freshnessEnding" })
	if i < 0 || v.Alarms[i].Count != 18 {
		t.Fatalf("alarms %+v, want freshnessEnding in 18 hours", v.Alarms)
	}
}

// The app's word on the network beneath the VPN reaches the daemon, its
// link-local resolver with its zone; an address that does not parse is
// left out and said.
func TestTheUnderlaysResolversAreReadAsTheAppSaysThem(t *testing.T) {
	u, err := parseUnderlay(`{"servers":["192.168.1.1","fe80:0:0:0:0:0:0:1%wlan0","nonsense"],"overTls":true,"privateDns":"dns.google"}`)
	want := []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("fe80::1%wlan0")}
	if err == nil || !slices.Equal(u.Servers, want) || !u.OverTLS || u.PrivateDNS != "dns.google" {
		t.Errorf("%+v, %v", u, err)
	}
	if u, err := parseUnderlay(""); err != nil || len(u.Servers) != 0 {
		t.Errorf("none: %+v, %v", u, err)
	}
}

// The view lists what each member publishes, routes and runs, and says the
// phone's settings and what juist status says beyond the state.
func TestTheViewSaysWhatMembersOfferAndTheDetails(t *testing.T) {
	s := sampleStatus()
	s.HTTPS = &ipc.HTTPS{Only: true, Relays: []string{"relay.example.org"}}
	v := viewOf(s, "")
	i := slices.IndexFunc(v.Members, func(m member) bool { return m.Name == "anna" })
	anna := v.Members[i]
	if !slices.Equal(anna.Published, []string{"wiki.example.org", "game.example.org:25565"}) ||
		!slices.Equal(anna.MembersOnly, []string{"wiki.example.org"}) || !slices.Equal(anna.Subnets, []string{"192.168.7.0/24"}) ||
		anna.Build != 22 {
		t.Errorf("anna: %+v", anna)
	}
	if !v.Settings.Names || !v.Settings.HTTPSOnly {
		t.Errorf("settings %+v", v.Settings)
	}
	d := v.Details
	if d.Schema != 22 || d.AppSchema != int(types.CurrentSchema) || d.Relays != 1 ||
		!slices.Equal(d.HTTPSRelays, []string{"relay.example.org"}) || len(d.Subnets) != 1 || !d.Subnets[0].InUse || d.Subnets[0].Router != "anna" {
		t.Errorf("details %+v", d)
	}
	s.Names.Off = true
	if viewOf(s, "").Settings.Names {
		t.Error("names said on while the phone's DNS is left alone")
	}
}

// The network beneath's routes are taken but for its default routes and what
// does not parse.
func TestTheUnderlaysRoutesLeaveOutItsDefaults(t *testing.T) {
	got := underlayRoutes(`{"routes":["192.168.1.0/24","0.0.0.0/0","::/0","fd12::/64","nonsense","10.1.2.3/8"]}`)
	want := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd12::/64"), netip.MustParsePrefix("10.0.0.0/8")}
	if !slices.Equal(got, want) {
		t.Errorf("routes %v, want %v", got, want)
	}
}

// The port mapper asks the network beneath's IPv4 gateway, none where it
// names none or another.
func TestTheUnderlaysGatewayIsIPv4(t *testing.T) {
	for in, want := range map[string]string{
		`{"gateway":"192.168.1.1"}`:     "192.168.1.1",
		`{"gateway":"::ffff:10.0.0.1"}`: "10.0.0.1",
		`{"gateway":"fe80::1"}`:         "",
		`{"gateway":"router"}`:          "",
		`{}`:                            "",
		``:                              "",
	} {
		if got := underlayGateway(in); got != want {
			t.Errorf("underlayGateway(%s) = %q, want %q", in, got, want)
		}
	}
}

// A device established before the network's prefixes were known, as during a
// join, is established again once they are, and not for the same prefixes.
func TestTheCoreRoutesTheNetworksPrefixesOnceKnown(t *testing.T) {
	changed := 0
	n := &network{c: &Core{logf: t.Logf}, coverChanged: func() error { changed++; return nil }}
	n.follow(&ipc.Status{})
	st := sampleStatus()
	st.V4Claims = []netip.Prefix{netip.MustParsePrefix("198.18.4.0/22")}
	n.follow(st)
	n.follow(st)
	if changed != 1 {
		t.Errorf("the VPN routed a new cover %d times, want once", changed)
	}
	if got := n.networkPrefixes(); !slices.Contains(got, st.V4Claims[0]) {
		t.Errorf("cover %v, want the network's IPv4 %v", got, st.V4Claims)
	}
	st.HostConflict = &ipc.HostConflict{Instance: 0}
	n.follow(st)
	if got := n.networkPrefixes(); slices.ContainsFunc(got, func(p netip.Prefix) bool { return p.Addr().Is4() }) || changed != 2 {
		t.Errorf("cover %v while a lower network holds the IPv4, want IPv6 alone", got)
	}
}

// No subnet route of one network takes what another of the phone's claims,
// IPv4 it yields to a lower slot too: the hub asks the lower slot first.
func TestASubnetLeavesThePhonesOtherNetworks(t *testing.T) {
	c := &Core{logf: t.Logf, nets: map[int]*network{}}
	low, high := &network{c: c, slot: 0, coverChanged: func() error { return nil }},
		&network{c: c, slot: 1, coverChanged: func() error { return nil }}
	st := sampleStatus()
	st.V4Claims = []netip.Prefix{netip.MustParsePrefix("10.7.0.0/24")}
	st.HostConflict = &ipc.HostConflict{Instance: 0}
	high.follow(st)
	c.nets[0], c.nets[1] = low, high
	want := []netip.Prefix{st.V4Claims[0], types.ULA(st.Network)}
	if got := low.otherOverlays(); !slices.Equal(got, want) {
		t.Errorf("slot 0 leaves %v to the others, want %v", got, want)
	}
	if got := high.otherOverlays(); len(got) != 0 {
		t.Errorf("slot 1 leaves %v, of no other network", got)
	}
}

// Failed and slow lookups are counted and kept, with their names, and a
// lookup answered at once is only counted.
func TestTheResolversLookupsAreDiagnosed(t *testing.T) {
	var logged []string
	s := newDNSStats(func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
	q := func(name string) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET})
		m, _ := b.Finish()
		return m
	}
	s.observe(q("example.org"), 0, nil, 20*time.Millisecond)
	s.observe(q("mtalk.google.com"), -1, errors.New("i/o timeout"), 3*time.Second)
	s.observe(q("android.googleapis.com"), 2, nil, 40*time.Millisecond)
	s.observe(q("slow.example.org"), 0, nil, 1500*time.Millisecond)
	d := s.snapshot()
	if d.Queries != 4 || d.Failed != 2 || d.Slow != 1 || d.MaxMillis != 3000 || len(d.Recent) != 3 {
		t.Fatalf("%+v", d)
	}
	if r := d.Recent[0]; r.Name != "mtalk.google.com" || r.Type != "AAAA" || r.Why != "i/o timeout" {
		t.Errorf("first failure kept as %+v", r)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "mtalk.google.com") {
		t.Errorf("logged %q, want the first failure alone", logged)
	}
}

// Slow lookups crowd out no failure: a report keeps the latest of each.
func TestSlowLookupsKeepTheFailures(t *testing.T) {
	s := newDNSStats(func(string, ...any) {})
	q := func(name string) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		m, _ := b.Finish()
		return m
	}
	s.observe(q("mtalk.google.com"), 2, nil, 30*time.Millisecond)
	for i := range recentLookups + 3 {
		s.observe(q(fmt.Sprintf("slow%d.example.org", i)), 0, nil, 1100*time.Millisecond)
	}
	d := s.snapshot()
	if len(d.Recent) != recentLookups+1 || d.Recent[0].Name != "mtalk.google.com" || d.Recent[0].Why != "SERVFAIL" {
		t.Errorf("kept %d lookups, the first %+v", len(d.Recent), d.Recent[0])
	}
	if last := d.Recent[len(d.Recent)-1]; last.Name != fmt.Sprintf("slow%d.example.org", recentLookups+2) {
		t.Errorf("the newest slow lookup kept is %s", last.Name)
	}
}

// A member relayed by one of Tailscale's servers is said to be, and a
// network that names those is not warned that no device may relay.
func TestTheViewSaysTailscalesRelay(t *testing.T) {
	s := sampleStatus()
	s.RelayCapable = 0
	bert := s.Devices[3].Identity
	s.Reach[1] = ipc.PeerReach{Identity: bert, Live: true, Relay: "Tailscale Frankfurt", PublicRelay: true}
	noRelay := func(v view) bool {
		return slices.ContainsFunc(v.Alarms, func(a alarm) bool { return a.Kind == "noRelay" })
	}
	v := viewOf(s, "")
	i := slices.IndexFunc(v.Members, func(m member) bool { return m.Name == "bert" })
	if i < 0 || v.Members[i].Relay != "Tailscale Frankfurt" || !v.Members[i].RelayPublic {
		t.Errorf("bert: %+v", v.Members)
	}
	if noRelay(v) {
		t.Error("a network with Tailscale's DERP is warned that no device may relay")
	}
	s.Tunnels.TunnelsDown, s.Tunnels.Seeking = []string{"cleo"}, nil
	if v := viewOf(s, ""); !slices.ContainsFunc(v.Alarms, func(a alarm) bool { return a.Kind == "noTrafficRelayed" }) {
		t.Errorf("a peer down where Tailscale relays is blamed on NAT: %+v", v.Alarms)
	}
	s.PublicDERP, s.Relays = false, 1
	if v := viewOf(s, ""); !slices.ContainsFunc(v.Alarms, func(a alarm) bool { return a.Kind == "noTrafficRelayed" }) {
		t.Errorf("a peer down where a member relays is blamed on NAT: %+v", v.Alarms)
	}
	s.Relays = 0
	v = viewOf(s, "")
	if !noRelay(v) {
		t.Error("a network with no relay at all is not warned")
	}
	if !slices.ContainsFunc(v.Alarms, func(a alarm) bool { return a.Kind == "noTraffic" }) {
		t.Errorf("a peer down with no relay at all is not blamed on NAT: %+v", v.Alarms)
	}
}
