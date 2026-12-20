package daemon

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/nning/juist/gossip"
	"github.com/nning/juist/internal/pairkey"
	"github.com/nning/juist/internal/statedir"
	"github.com/nning/juist/ipc"
	"github.com/nning/juist/trust/log"
	"github.com/nning/juist/types"
)

func detailOf(n *meshNode, id types.Identity) ipc.DeviceDetail {
	for _, dd := range n.d.Devices() {
		if dd.Identity == id {
			return dd
		}
	}
	return ipc.DeviceDetail{}
}

// A member asked through the tunnel says what it runs, and when it was last
// heard and what it said outlast a restart.
func TestWhatAMemberRunsIsAskedAndKept(t *testing.T) {
	m := &mesh{t: t, nw: newNetwork(t, 2), hub: &lanHub{}, mutate: inTunnel}
	kept := []*persisted{keep(t, m.nw), keep(t, m.nw)}
	clock := &passing{}
	for i := range 2 {
		m.nodes = append(m.nodes, m.startKept(t, i, m.nw.devices[i], kept[i], clock))
	}
	a, b := m.nodes[0], m.nodes[1]
	want := ownAbout()
	learnWhatRuns(t, a, b, clock)
	before := detailOf(a, b.id())
	if self := detailOf(a, a.id()); self.Version != want.Version || self.Platform != want.Platform {
		t.Fatalf("this device says it runs %q on %q, want %+v", self.Version, self.Platform, want)
	}
	// The version learned is written at the next check.
	a.d.refreshReach(t.Context())
	a.halt()
	m.nodes[0] = m.startKept(t, 0, m.nw.devices[0], kept[0], clock)
	after := detailOf(m.nodes[0], b.id())
	if after.Version != before.Version || after.Platform != before.Platform || after.Heard < before.Heard {
		t.Fatalf("after a restart a knows b as %+v, before as %+v", after, before)
	}
}

func startSeen(t *testing.T) (*mesh, []*persisted, *passing) {
	m := &mesh{t: t, nw: newNetwork(t, 2), hub: &lanHub{}, mutate: inTunnel}
	kept := []*persisted{keep(t, m.nw), keep(t, m.nw)}
	clock := &passing{}
	for i := range 2 {
		m.nodes = append(m.nodes, m.startKept(t, i, m.nw.devices[i], kept[i], clock))
	}
	learnWhatRuns(t, m.nodes[0], m.nodes[1], clock)
	return m, kept, clock
}

// learnWhatRuns has a ask b until it answers, a question that failed, as
// before the tunnel carries log sync, again past askAfterChange.
func learnWhatRuns(t *testing.T, a, b *meshNode, clock *passing) {
	t.Helper()
	want := ownAbout()
	waitFor(t, time.Minute, "a to learn what b runs", func() bool {
		if dd := detailOf(a, b.id()); dd.Asked > 0 && dd.Version == "" && !a.d.seenAsking(b.id()) {
			clock.advance(askAfterChange)
		}
		a.d.refreshReach(t.Context())
		dd := detailOf(a, b.id())
		return dd.Version == want.Version && dd.Platform == want.Platform && dd.Heard > 0
	})
}

func (d *Daemon) seenAsking(id types.Identity) bool {
	d.seen.mu.Lock()
	defer d.seen.mu.Unlock()
	return d.seen.asking[id]
}

// A member is asked at the hour, and again 5 minutes on where it restarted,
// which its new disco key says, or the question failed; nothing else it
// announces counts, and what was asked outlasts this juistd's restart.
func TestWhenAMemberIsAskedAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.cbor")
	s := seenStore{path: path}
	s.load(t.Logf)
	id := types.Identity{1}
	at := time.Unix(1_800_000_000, 0)
	ep := gossip.Endpoint{Identity: id, Disco: gossip.DiscoKey{1}, Seq: 1}
	s.member(id)
	s.answered(id, ep.Disco, gossip.About{Version: "v0.38.0"}, nil, at, t.Logf)
	s.save(at, t.Logf)
	s = seenStore{path: path}
	s.load(t.Logf)
	m := s.byID[id]
	moved := ep
	moved.Seq, moved.Addrs, moved.Share = 2, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.7:41641")}, &gossip.Share{Port: 80, Until: 9}
	restarted := ep
	restarted.Seq, restarted.Disco = 3, gossip.DiscoKey{2}
	for _, tc := range []struct {
		what  string
		ep    gossip.Endpoint
		after time.Duration
		want  bool
	}{
		{"renewed or moved", moved, 6 * time.Minute, false},
		{"restarted, too soon", restarted, 4 * time.Minute, false},
		{"restarted", restarted, 6 * time.Minute, true},
		{"at the hour", ep, time.Hour, true},
	} {
		if got := m.due(&tc.ep, true, at.Add(tc.after)); got != tc.want {
			t.Errorf("%s, %v on: due is %v", tc.what, tc.after, got)
		}
	}
	s.answered(id, ep.Disco, gossip.About{}, errors.New("dial tcp: i/o timeout"), at, t.Logf)
	if !m.due(&ep, true, at.Add(6*time.Minute)) || m.due(&ep, true, at.Add(4*time.Minute)) {
		t.Error("a failed question is not asked again 5 minutes on")
	}
	if m.Version != "v0.38.0" {
		t.Errorf("a failed question left the version %q", m.Version)
	}
}

func keptSeen(t *testing.T, p *persisted, id types.Identity) seenMember {
	t.Helper()
	b, err := os.ReadFile(statedir.DevicesPath(p.home))
	if err != nil {
		t.Fatal(err)
	}
	var held []seenMember
	if err := cbor.Unmarshal(b, &held); err != nil {
		t.Fatal(err)
	}
	for _, m := range held {
		if m.ID == id {
			return m
		}
	}
	return seenMember{}
}

// A member re-signs its announcement every few minutes though nothing in it
// changed; that alone is not asked about again before the hour.
func TestARenewalAloneIsNotAskedAgain(t *testing.T) {
	m, _, clock := startSeen(t)
	a, b := m.nodes[0], m.nodes[1]
	first := detailOf(a, b.id()).Asked
	for range 3 {
		clock.advance(6 * time.Minute)
		before, _ := a.d.endpoints.Get(b.id())
		renewed, ok := b.d.announcement()
		if !ok || !before.SameAs(&renewed) || renewed.Seq <= before.Seq {
			t.Fatal("b's announcement is not a renewal alone")
		}
		a.d.endpoints.Add(renewed)
		for range 3 {
			a.d.refreshReach(t.Context())
			time.Sleep(500 * time.Millisecond)
		}
		if asked := detailOf(a, b.id()).Asked; asked != first {
			t.Fatalf("b was asked again %v after the last time, on a renewal alone", time.Duration(asked-first)*time.Second)
		}
	}
}

// Last heard moving in steps shorter than the save interval is still
// written, and juistd's close writes what is left.
func TestLastHeardIsWrittenAsItMoves(t *testing.T) {
	m, kept, clock := startSeen(t)
	a, b := m.nodes[0], m.nodes[1]
	start := keptSeen(t, kept[0], b.id()).Heard
	for range 4 {
		clock.advance(2 * time.Minute)
		ep, _ := b.d.publishedAnnouncement()
		a.d.endpoints.Add(ep)
		a.d.refreshReach(t.Context())
	}
	heard := detailOf(a, b.id()).Heard
	if file := keptSeen(t, kept[0], b.id()).Heard; file == start || heard-file >= int64(saveSeenEvery/time.Second) {
		t.Fatalf("8 minutes on, b's last heard is %d in memory and %d in the file, %d at the start", heard, file, start)
	}
	a.halt()
	if file := keptSeen(t, kept[0], b.id()).Heard; file != detailOf(a, b.id()).Heard {
		t.Fatalf("closing a left b's last heard at %d, not %d", file, detailOf(a, b.id()).Heard)
	}
}

// A question closed unanswered keeps what the member said before: a juist
// that answers closes one too when it is busy.
func TestAQuestionClosedUnansweredKeepsTheVersion(t *testing.T) {
	var s seenStore
	s.load(t.Logf)
	id := types.Identity{1}
	s.member(id)
	s.answered(id, gossip.DiscoKey{}, gossip.About{Version: "v0.38.0", Platform: "linux/amd64"}, nil, time.Unix(100, 0), t.Logf)
	s.answered(id, gossip.DiscoKey{}, gossip.About{}, gossip.ErrNoAbout, time.Unix(200, 0), t.Logf)
	if m := s.byID[id]; m.Version != "v0.38.0" || m.Platform != "linux/amd64" || m.Asked != 200 {
		t.Fatalf("after a closed question the member is kept as %+v", *m)
	}
}

// A member removed from the log is dropped from what juistd keeps.
func TestARemovedMemberIsDropped(t *testing.T) {
	m, kept, clock := startSeen(t)
	a, b := m.nodes[0], m.nodes[1]
	m.apply(t, a, func(l *log.Builder) (types.AUM, error) { return l.RemoveNode(b.id(), m.nw.sealer()) })
	clock.advance(time.Minute)
	a.d.refreshReach(t.Context())
	for _, dd := range a.d.Devices() {
		if dd.Identity == b.id() {
			t.Fatalf("a removed member is still listed: %+v", dd)
		}
	}
	a.halt()
	if kept := keptSeen(t, kept[0], b.id()); kept.ID == b.id() {
		t.Fatalf("a removed member is still kept: %+v", kept)
	}
}

// Where the linker stamps a version, as in the Android app's library, whose
// main module Go stamps "(devel)", that is said.
func TestAStampedVersionIsSaid(t *testing.T) {
	if got := versionOf("v0.38.0-0.20261214-abc"); got != "v0.38.0-0.20261214-abc" {
		t.Errorf("the stamped version reads %q", got)
	}
	if got := versionOf(""); got == "" {
		t.Error("without a stamp the version is empty")
	}
}

// Under a fork alarm nobody can say who is a member, and nobody is dropped.
func TestAnAlarmDropsNothingKept(t *testing.T) {
	f := newReconcileFixture(t, 3)
	a := f.nw.devices[1]
	f.d.seen.member(a.record.Identity).Version = "v0.38.0"
	first, second := f.nw.conflictingFork(t, f.auth, a.record.Identity)
	if err := f.auth.Inform(first, second); err != nil {
		t.Fatalf("informing the fork: %v", err)
	}
	if f.auth.Alarm() == nil {
		t.Fatal("a conflicting fork did not raise an alarm")
	}
	f.d.seen.dirty = true
	f.d.noteSeen(t.Context(), nil, time.Now())
	if m := f.d.seen.byID[a.record.Identity]; m == nil || m.Version != "v0.38.0" {
		t.Fatalf("under an alarm a member is kept as %+v", m)
	}
}

// A member whose clock runs ahead is not heard by its announcement until
// this clock reaches it.
func TestAClockAheadIsNotHeardNow(t *testing.T) {
	f := newReconcileFixture(t, 2)
	dev := f.nw.devices[1]
	e, err := endpointFor(dev, 7001)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.Seq = uint64(now.Add(2 * time.Hour).Unix())
	if err := e.SignPQ(dev.identity, types.CurrentSchema); err != nil {
		t.Fatal(err)
	}
	if err := f.d.Learn(e); err != nil {
		t.Fatal(err)
	}
	f.d.noteSeen(t.Context(), []tunnelCheck{{id: dev.record.Identity}}, now)
	if heard := f.d.seen.byID[dev.record.Identity].Heard; heard != 0 {
		t.Fatalf("a member never heard but numbering ahead was last heard at %v", time.Unix(heard, 0))
	}
}

// The pair key shown is the one the tunnel is given: the store's generation
// while it is, the group key's when the tunnel falls back to it.
func TestThePairKeyShownIsTheTunnels(t *testing.T) {
	f := newReconcileFixture(t, 2)
	dev := f.nw.devices[1]
	e, err := endpointFor(dev, 7001)
	if err != nil {
		t.Fatal(err)
	}
	f.learnPaired(t, dev, e)
	if err := f.d.Reconcile(); err != nil {
		t.Fatal(err)
	}
	f.d.mu.Lock()
	given := f.d.psks[dev.record.Identity]
	f.d.mu.Unlock()
	if dd := detailOf(&meshNode{d: f.d}, dev.record.Identity); given.stage != pairkey.StagePair || dd.Pair == 0 || !dd.Installed {
		t.Fatalf("paired (stage %v), the member is shown as %+v", given.stage, dd)
	}
	f.d.notePSK(&dev.record, pairkey.Key{}, pairkey.StageGroup, "")
	if dd := detailOf(&meshNode{d: f.d}, dev.record.Identity); dd.Pair != 0 || !dd.Group {
		t.Fatalf("on the group key, the member is shown as %+v", dd)
	}
	f.d.notePSK(&dev.record, pairkey.Unknown, pairkey.StageUnknown, "")
	if dd := detailOf(&meshNode{d: f.d}, dev.record.Identity); dd.Installed || dd.Group || dd.Pair != 0 {
		t.Fatalf("on a key nobody holds, the member is shown as %+v", dd)
	}
}

// A member that restarts after this juistd did is asked again 5 minutes on,
// not at the hour.
func TestARestartAfterOursIsAsked(t *testing.T) {
	m, kept, clock := startSeen(t)
	a, b := m.nodes[0], m.nodes[1]
	a.halt()
	a = m.startKept(t, 0, m.nw.devices[0], kept[0], clock)
	m.nodes[0] = a
	first := detailOf(a, b.id()).Asked
	if first == 0 {
		t.Fatal("what was asked did not outlast the restart")
	}
	before, _ := a.d.endpoints.Get(b.id())
	b.halt()
	session, err := NewSession()
	if err != nil {
		t.Fatal(err)
	}
	kept[1].session = session
	m.nodes[1] = m.startKept(t, 1, m.nw.devices[1], kept[1], clock)
	b = m.nodes[1]
	waitFor(t, time.Minute, "a to hear b's restart", func() bool {
		a.d.refreshReach(t.Context())
		ep, _ := a.d.endpoints.Get(b.id())
		return ep.Disco != before.Disco && detailOf(a, b.id()).Asked == first
	})
	clock.advance(askAfterChange + time.Minute)
	waitFor(t, 20*time.Second, "a to ask b again", func() bool {
		a.d.refreshReach(t.Context())
		return detailOf(a, b.id()).Asked != first
	})
}

// A run numbers its announcements past the previous run's, which the
// members still hold and nobody can echo back to it while they dial its
// former disco key.
func TestARestartNumbersPastThePreviousRun(t *testing.T) {
	m, kept, clock := startSeen(t)
	a, b := m.nodes[0], m.nodes[1]
	ahead := uint64(clock.now().Unix()) + 30
	b.d.mu.Lock()
	b.d.session.passSeq(ahead)
	b.d.announced, b.d.signed = nil, nil
	b.d.mu.Unlock()
	b.d.MarkDirty()
	waitFor(t, time.Minute, "a to hold b's announcement numbered ahead", func() bool {
		ep, ok := a.d.endpoints.Get(b.id())
		return ok && ep.Seq > ahead
	})
	before, _ := a.d.endpoints.Get(b.id())
	b.halt()
	session, err := NewSession()
	if err != nil {
		t.Fatal(err)
	}
	kept[1].session = session
	m.nodes[1] = m.startKept(t, 1, m.nw.devices[1], kept[1], clock)
	b = m.nodes[1]
	waitFor(t, time.Minute, "a to hear b's restart", func() bool {
		ep, _ := a.d.endpoints.Get(b.id())
		return ep.Disco != before.Disco
	})
}

// The last announcement number outlives the run, as no device of its own,
// and one past the clock by more than carriedSeqAhead is not carried on.
func TestTheLastAnnouncementNumberIsKeptAsNoDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.cbor")
	now := time.Now()
	for _, tc := range []struct {
		ahead time.Duration
		want  bool
	}{{30 * time.Second, true}, {2 * carriedSeqAhead, false}} {
		s := &seenStore{path: path}
		s.load(t.Logf)
		s.member(types.Identity{1})
		seq := uint64(now.Add(tc.ahead).Unix())
		s.noteAnnounced(seq)
		s.save(now, t.Logf)
		next := &seenStore{path: path}
		next.load(t.Logf)
		if got := next.carried(now); (got == seq) != tc.want || !tc.want && got != 0 {
			t.Errorf("%v ahead: carried %d, want %v", tc.ahead, got, tc.want)
		}
		if len(next.byID) != 1 || next.byID[types.Identity{}] != nil {
			t.Errorf("%v ahead: the number was read as a device: %v", tc.ahead, next.byID)
		}
	}
}

// A question asked while only a hint is held keeps no disco key, which a
// hint's may be forged, so the announcement after it is no restart.
func TestAHintsDiscoKeyIsNotKeptAsAsked(t *testing.T) {
	f := newReconcileFixture(t, 2)
	dev := f.nw.devices[1]
	e, err := endpointFor(dev, 7001)
	if err != nil {
		t.Fatal(err)
	}
	f.learnHint(t, dev, e, func(h *gossip.Endpoint) { h.Seq, h.Disco = 2, gossip.DiscoKey{9} })
	f.d.noteSeen(t.Context(), []tunnelCheck{{namedPeer: namedPeer{id: dev.record.Identity}, reach: ipc.PeerReach{Live: true}}}, time.Now())
	waitFor(t, 30*time.Second, "the question to end", func() bool { return !f.d.seenAsking(dev.record.Identity) })
	f.d.seen.mu.Lock()
	defer f.d.seen.mu.Unlock()
	if m := f.d.seen.byID[dev.record.Identity]; m.Asked == 0 || !m.AskedDisco.IsZero() {
		t.Fatalf("asked at a hint, the member is kept as %+v", *m)
	}
}
