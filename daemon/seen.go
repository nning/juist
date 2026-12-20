package daemon

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/nning/juist/gossip"
	"github.com/nning/juist/internal/pairkey"
	"github.com/nning/juist/internal/statedir"
	"github.com/nning/juist/ipc"
	"github.com/nning/juist/types"
)

const (
	// askEvery is how often a reached member is asked what juist it runs,
	// and askAfterChange how soon again once it restarted, which its new
	// disco key says, or the question failed.
	askEvery       = time.Hour
	askAfterChange = 5 * time.Minute

	// maxAsking bounds the questions in flight.
	maxAsking = 4

	// saveSeenEvery is how often what changed is written out.
	saveSeenEvery = 5 * time.Minute

	// carriedSeqAhead bounds how far past the clock a previous run's last
	// announcement number is carried on; past it, that run's clock was ahead.
	carriedSeqAhead = time.Minute
)

// A seenMember is what juistd keeps of a member for juist devices NAME.
type seenMember struct {
	ID       types.Identity `cbor:"1,keyasint"`
	Heard    int64          `cbor:"2,keyasint,omitempty"`
	Version  string         `cbor:"3,keyasint,omitempty"`
	Platform string         `cbor:"4,keyasint,omitempty"`
	Asked    int64          `cbor:"5,keyasint,omitempty"`
	// AskedDisco is the disco key it announced when last asked, and Failed
	// whether that question went unanswered for a dial or a timeout.
	AskedDisco gossip.DiscoKey `cbor:"7,keyasint,omitempty"`
	Failed     bool            `cbor:"8,keyasint,omitempty"`
	// Announced is this device's last announcement number, kept under the
	// zero identity, which builds without it drop as no member's.
	Announced uint64 `cbor:"10,keyasint,omitempty"`
}

// due reports whether m is to be asked at now, its announcement ep held
// or not.
func (m *seenMember) due(ep *gossip.Endpoint, held bool, now time.Time) bool {
	since := now.Sub(time.Unix(m.Asked, 0))
	if since >= askEvery {
		return true
	}
	restarted := held && !ep.HintAlone() && !m.AskedDisco.IsZero() && ep.Disco != m.AskedDisco
	return since >= askAfterChange && (m.Failed || restarted)
}

// seenStore holds the members' seenMember, written to path.
type seenStore struct {
	mu     sync.Mutex
	path   string
	byID   map[types.Identity]*seenMember
	saved  time.Time
	dirty  bool
	asking map[types.Identity]bool
	// announced is this device's last announcement number, a previous
	// run's once loaded.
	announced uint64
}

var seenFileMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{MaxArrayElements: 2 * types.MaxNodesBelow87}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// load reads what a previous run kept; a missing or unreadable file is a
// first run, since what it holds is shown and never acted on.
func (s *seenStore) load(logf func(string, ...any)) {
	s.byID, s.asking = map[types.Identity]*seenMember{}, map[types.Identity]bool{}
	if s.path == "" {
		return
	}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var held []seenMember
	if err == nil {
		err = seenFileMode.Unmarshal(b, &held)
	}
	if err != nil {
		logf("daemon: %s was ignored: %v", s.path, err)
		return
	}
	for i := range held {
		if held[i].ID.IsZero() {
			s.announced = held[i].Announced
			continue
		}
		s.byID[held[i].ID] = &held[i]
	}
}

// carried is the previous run's last announcement number where a new run
// is to number past it: not past the clock by more than carriedSeqAhead.
func (s *seenStore) carried(now time.Time) uint64 {
	if s.announced > uint64(now.Add(carriedSeqAhead).Unix()) {
		return 0
	}
	return s.announced
}

// noteAnnounced keeps seq as the last announcement number; under mu.
func (s *seenStore) noteAnnounced(seq uint64) {
	if seq > s.announced {
		s.announced, s.dirty = seq, true
	}
}

// save writes what is kept out; under mu.
func (s *seenStore) save(now time.Time, logf func(string, ...any)) {
	s.saved, s.dirty = now, false
	if s.path == "" {
		return
	}
	out := make([]seenMember, 0, len(s.byID)+1)
	for _, m := range s.byID {
		out = append(out, *m)
	}
	if s.announced > 0 {
		out = append(out, seenMember{Announced: s.announced})
	}
	slices.SortFunc(out, func(a, b seenMember) int { return a.ID.Compare(b.ID) })
	b, err := cbor.Marshal(out)
	if err == nil {
		err = statedir.WriteFilePrivate(s.path, b)
	}
	if err != nil {
		logf("daemon: writing %s: %v", s.path, err)
	}
}

func (s *seenStore) member(id types.Identity) *seenMember {
	m := s.byID[id]
	if m == nil {
		m = &seenMember{ID: id}
		s.byID[id] = m
	}
	return m
}

// stampedVersion is set by the linker where Go stamps no version of
// juist's own, as in the Android app's library.
var stampedVersion string

// ownAbout is what this juist says it runs.
func ownAbout() gossip.About {
	return gossip.About{Version: versionOf(stampedVersion), Platform: runtime.GOOS + "/" + runtime.GOARCH}
}

func versionOf(stamped string) string {
	if stamped != "" {
		return stamped
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "unknown"
}

// noteSeen keeps when each checked member was last heard, and asks those
// whose tunnel is up what they run where that is due.
func (d *Daemon) noteSeen(ctx context.Context, checks []tunnelCheck, now time.Time) {
	tunnels := d.manager.Tunnels()
	// Under an alarm the state is not to be read, and nobody is dropped.
	state, err := d.gossipState()
	s := &d.seen
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noteAnnounced(d.session.lastSeq())
	if err == nil {
		for id := range s.byID {
			if !state.IsMember(id) {
				delete(s.byID, id)
				s.dirty = true
			}
		}
	}
	for _, c := range checks {
		m := s.member(c.id)
		heard := int64(0)
		if t, ok := tunnels[c.peer.ID]; ok && !t.LastHandshake.IsZero() {
			heard = t.LastHandshake.Unix()
		}
		ep, held := d.endpoints.Get(c.id)
		// A clock ahead of this one says nothing of when it was heard.
		if held && !ep.HintAlone() && !signedAt(ep).After(now) {
			heard = max(heard, signedAt(ep).Unix())
		}
		if heard > m.Heard {
			m.Heard, s.dirty = heard, true
		}
		if c.reach.Live && m.due(&ep, held, now) && !s.asking[c.id] && len(s.asking) < maxAsking && d.waits.track() {
			s.asking[c.id] = true
			var disco gossip.DiscoKey // a hint's may be forged
			if held && !ep.HintAlone() {
				disco = ep.Disco
			}
			go d.askAbout(ctx, c.id, disco)
		}
	}
	if s.dirty && now.Sub(s.saved) >= saveSeenEvery {
		s.save(now, d.logf)
	}
}

// saveSeen writes out what changed since the last save.
func (d *Daemon) saveSeen() {
	s := &d.seen
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noteAnnounced(d.session.lastSeq())
	if s.dirty {
		s.save(d.now(), d.logf)
	}
}

// askAbout asks the member id what it runs, through the tunnel; disco is
// the disco key it announces.
func (d *Daemon) askAbout(ctx context.Context, id types.Identity, disco gossip.DiscoKey) {
	defer d.waits.done()
	var about gossip.About
	err := errors.New("no overlay address")
	if addrs := d.overlayGossipAddrs(id); len(addrs) > 0 {
		actx, cancel := context.WithTimeout(ctx, gossip.DefaultTimeout)
		about, err = d.gossip.AskAbout(actx, addrs[0], id)
		cancel()
	}
	d.seen.answered(id, disco, about, err, d.now(), d.logf)
}

// answered keeps what the member id, announcing disco, answered when asked
// at now.
func (s *seenStore) answered(id types.Identity, disco gossip.DiscoKey, about gossip.About, err error, now time.Time, logf func(string, ...any)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.asking, id)
	m := s.byID[id]
	if m == nil {
		return // removed meanwhile
	}
	m.Asked, m.AskedDisco, m.Failed, s.dirty = now.Unix(), disco, false, true
	switch {
	// A juist that answers may also close a question unread, when busy, so
	// a closed connection keeps what was said before.
	case errors.Is(err, gossip.ErrNoAbout):
	case err != nil:
		m.Failed = true
		logf("daemon: asking %v what it runs: %v", id.ShortString(), err)
	case about.Version != m.Version || about.Platform != m.Platform:
		m.Version, m.Platform = about.Version, about.Platform
		s.dirty, s.saved = true, time.Time{}
	}
}

// Devices is what juistd knows of each member beyond the status, this
// device included.
func (d *Daemon) Devices() []ipc.DeviceDetail {
	d.mu.Lock()
	wgs := make(map[types.Identity]types.WGKey, len(d.installed))
	peers := make(map[types.Identity]uint64, len(d.installed))
	for _, p := range d.installed {
		wgs[p.id], peers[p.id] = p.wg, p.peer.ID
	}
	stages := make(map[types.Identity]pairkey.Stage, len(d.psks))
	for id, g := range d.psks {
		stages[id] = g.stage
	}
	d.mu.Unlock()
	var uses map[types.WGKey]pairkey.Use
	d.readPairs(func(s *pairkey.Store) { uses = s.InUse() })
	tunnels := d.manager.Tunnels()
	self := ownAbout()
	out := []ipc.DeviceDetail{{Identity: d.self, Heard: d.now().Unix(), Version: self.Version, Platform: self.Platform}}
	s := &d.seen
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := map[types.Identity]bool{}
	for id := range s.byID {
		ids[id] = true
	}
	for id := range peers {
		ids[id] = true
	}
	for id := range ids {
		dd := ipc.DeviceDetail{Identity: id}
		if m := s.byID[id]; m != nil {
			dd.Heard, dd.Version, dd.Platform, dd.Asked = m.Heard, m.Version, m.Platform, m.Asked
		}
		if t, ok := tunnels[peers[id]]; ok && t.Direct.IsValid() {
			dd.Endpoint = t.Direct.String()
		}
		if wg, ok := wgs[id]; ok {
			// A key nobody holds, of an epoch past this device's, is no key
			// this device can name.
			dd.Installed, dd.Group = stages[id] != pairkey.StageUnknown, stages[id] == pairkey.StageGroup
			if u := uses[wg]; stages[id] == pairkey.StagePair {
				dd.Pair, dd.Ephemeral, dd.KEMs = u.N, u.Ephemeral, u.KEMs
			}
		}
		out = append(out, dd)
	}
	slices.SortFunc(out[1:], func(a, b ipc.DeviceDetail) int { return a.Identity.Compare(b.Identity) })
	return out
}
