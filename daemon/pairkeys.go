package daemon

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"sync"

	"github.com/nning/juist/gossip"
	"github.com/nning/juist/internal/atomicfile"
	"github.com/nning/juist/internal/keys"
	"github.com/nning/juist/internal/pairkey"
	"github.com/nning/juist/internal/statedir"
	"github.com/nning/juist/trust/log"
	"github.com/nning/juist/types"
)

// A pskGiven is the preshared key a peer was last given, and what it is.
type pskGiven struct {
	key   pairkey.Key
	stage pairkey.Stage
}

// A pairStore is the preshared keys this node holds with its peers, the
// file they are kept in, where path is not empty, and what was last kept
// there; mu is innermost.
type pairStore struct {
	*pairkey.Store
	path string
	mu   sync.Mutex
	kept []byte
}

// loadPairStore reads the preshared keys kept at path, or starts a store of
// its own where there is none or none decodes, which every peer reads as
// this node having given up the keys it held. A file it cannot read or
// unseal is an error: the first change would overwrite it.
func loadPairStore(path string, logf func(string, ...any)) (*pairStore, error) {
	p := &pairStore{path: path}
	text, err := p.readText()
	if err != nil {
		return nil, fmt.Errorf("daemon: reading the preshared keys kept: %w", err)
	}
	s, err := decodePairStore(text)
	if err != nil {
		logf("daemon: reading the preshared keys kept, starting over: %v", err)
	}
	if s == nil {
		s = pairkey.NewStore()
	}
	p.Store = s
	p.kept, _ = s.Encode()
	return p, nil
}

// readText is the file's text, unsealed, "" where there is none.
func (p *pairStore) readText() (string, error) {
	if p.path == "" {
		return "", nil
	}
	atomicfile.Sweep(p.path)
	b, err := keys.ReadPrivate(p.path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return keys.OpenText(p.path, string(b))
}

// decodePairStore is the store text holds, nil where text is empty.
func decodePairStore(text string) (*pairkey.Store, error) {
	if text == "" {
		return nil, nil
	}
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			raw, err := base64.StdEncoding.DecodeString(line)
			if err != nil {
				return nil, err
			}
			return pairkey.DecodeStore(raw)
		}
	}
	return nil, errors.New("no store in the file")
}

func (p *pairStore) save(b []byte) error {
	if p.path == "" {
		return nil
	}
	text, err := keys.SealText("# juist preshared keys this device holds with its peers; as secret as node.keys\n" +
		base64.StdEncoding.EncodeToString(b) + "\n")
	if err != nil {
		return err
	}
	return statedir.WriteFilePrivate(p.path, []byte(text))
}

// change runs fn on the store and, where it changed anything, keeps the
// store before anything else reads it: a change that cannot be kept is
// undone, so no peer is told of a key this device would not hold after a
// restart. It reports whether a change was kept.
func (p *pairStore) change(fn func(*pairkey.Store) bool, logf func(string, ...any)) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !fn(p.Store) {
		return false
	}
	b, err := p.Encode()
	if err == nil {
		err = p.save(b)
	}
	if err != nil {
		logf("daemon: keeping the preshared keys, so the change is undone: %v", err)
		if rerr := p.Restore(p.kept); rerr != nil {
			logf("daemon: undoing a change to the preshared keys: %v", rerr)
		}
		return false
	}
	p.kept = b
	return true
}

// changePairs is [pairStore.change] on this node's store.
func (d *Daemon) changePairs(change func(*pairkey.Store) bool) bool {
	return d.pairs.change(change, d.logf)
}

// readPairs runs read on the pair store, as kept.
func (d *Daemon) readPairs(read func(*pairkey.Store)) {
	d.pairs.mu.Lock()
	defer d.pairs.mu.Unlock()
	read(d.pairs.Store)
}

// keepSeeds adds the seeds of the epochs held to the pair store, so a peer
// behind is reached on its epoch's group key after the keyring dropped it.
// Unlike a pair key, a seed the keyring holds is recovered on restart, so a
// failed write keeps it in memory to match the epoch announced.
func (d *Daemon) keepSeeds() {
	epochs, held := d.keyring.Held()
	p := d.pairs
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := false
	for i, e := range epochs {
		changed = p.AddSeed(e, held[i].PSKSeed(e)) || changed
	}
	if !changed {
		return
	}
	b, err := p.Encode()
	if err != nil {
		d.logf("daemon: encoding the preshared keys: %v", err)
		return
	}
	p.kept = b
	if err := p.save(b); err != nil {
		d.logf("daemon: keeping the group-key seeds: %v", err)
	}
}

// pqEpoch is what this node announces of its preshared keys: the newest
// epoch it holds and its pair store, zero where it holds no epoch.
func (d *Daemon) pqEpoch() (epoch, store uint64) {
	e, _, ok := d.keyring.Latest()
	if !ok {
		return 0, 0
	}
	return e, d.pairs.ID()
}

// pairEnv is the pair this node and member n form, as state and n's
// announcement ep say, or false where their handshakes mix in no key at all.
// Where ep is a hint alone, this node's newest epoch and the store of the
// pair held stand in for what n's announcement names: a forged hint would
// pick a key its author holds.
func (d *Daemon) pairEnv(state *log.State, n *types.NodeRecord, ep gossip.Endpoint) (*pairkey.Env, bool) {
	if !ep.PQ() && !ep.HintAlone() || ep.Identity != n.Identity {
		return nil, false
	}
	own, _, ok := d.keyring.Latest()
	self, member := state.Node(d.self)
	if !ok || !member {
		return nil, false
	}
	epoch, store, schema := min(own, ep.Epoch), ep.PairStore, ep.Schema
	if ep.HintAlone() {
		epoch, schema = own, 0
		d.readPairs(func(s *pairkey.Store) { store = s.PeerStore(n.WireGuard) })
	}
	return &pairkey.Env{
		Network:     state.GenesisHash(),
		Self:        pairkey.Side{ID: d.self, WG: self.WireGuard},
		Peer:        pairkey.Side{ID: n.Identity, WG: n.WireGuard},
		PeerMLKEM:   n.MLKEM,
		PeerHybrid:  n.Hybrid,
		PeerStore:   store,
		PeerSigning: n.Signing,
		Epoch:       epoch,
		PeerSchema:  schema,
		Schema:      state.Schema(),
		Decap:       d.own.Load().recipient.Decapsulate,
		Hybrid:      d.own.Load().recipient.HPKE(),
		Now:         d.now(),
	}, true
}

// pairEnvFor is [Daemon.pairEnv] for the live member id, as the log and the
// announcements held stand now, and false where a hint alone is held: an
// exchange moves only against its peer's own announcement.
func (d *Daemon) pairEnvFor(id types.Identity) (*pairkey.Env, bool) {
	d.authMu.Lock()
	state, err := d.authority.TrustedState()
	d.authMu.Unlock()
	if err != nil {
		return nil, false
	}
	n, ok := state.Node(id)
	if !ok || n.Expired(d.now().Unix()) {
		return nil, false
	}
	ep, ok := d.endpoints.Get(id)
	if !ok || ep.HintAlone() {
		return nil, false
	}
	return d.pairEnv(state, &n, ep)
}

// pairMsg is this node's message to the member to in the exchange of a
// preshared key, signed; nil where there is none to send.
func (d *Daemon) pairMsg(to types.Identity) *pairkey.Msg {
	env, ok := d.pairEnvFor(to)
	if !ok {
		return nil
	}
	d.advancePair(env, to.ShortString(), false)
	var m pairkey.Msg
	d.readPairs(func(s *pairkey.Store) { m = s.Outgoing(env) })
	if err := m.Sign(d.identity, env.Network, env.Schema); err != nil {
		d.logf("daemon: signing a preshared key's message: %v", err)
		return nil
	}
	return &m
}

// onPair takes a member's message in the exchange of a preshared key,
// returning a release function where the pair moved.
func (d *Daemon) onPair(m *pairkey.Msg) func() {
	env, ok := d.pairEnvFor(m.From)
	if !ok {
		return nil
	}
	if err := m.Verify(env.Network, env.PeerSigning); err != nil {
		d.logf("daemon: dropping a preshared key's message: %v", err)
		return nil
	}
	var paired bool
	if !d.changePairs(func(s *pairkey.Store) bool {
		_, before := s.Key(env)
		changed, err := s.Take(env, m)
		if err != nil {
			d.logf("daemon: a preshared key with %v: %v", m.From.ShortString(), err)
		}
		_, after := s.Key(env)
		paired = before != pairkey.StagePair && after == pairkey.StagePair
		return changed
	}) {
		return nil
	}
	d.wantPair(m.From)
	if !d.overlayOnly || !paired {
		return func() {}
	}
	return d.holdGroupTunnel(m.From)
}

// holdGroupTunnel keeps id's group-key tunnel up until the session carrying
// the reply finishes, so a concurrent reconcile does not reset it mid-flight.
func (d *Daemon) holdGroupTunnel(id types.Identity) func() {
	d.mu.Lock()
	if d.pairing == nil {
		d.pairing = map[types.Identity]int{}
	}
	d.pairing[id]++
	d.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			d.mu.Lock()
			n := d.pairing[id] - 1
			if n <= 0 {
				delete(d.pairing, id)
			} else {
				d.pairing[id] = n
			}
			held := n <= 0 && d.psks[id].stage == pairkey.StageGroup
			d.mu.Unlock()
			if held {
				d.reconcileSoon()
			}
		})
	}
}

func (d *Daemon) heldGroupKey(id types.Identity) (pairkey.Key, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	g, ok := d.psks[id]
	if !ok || g.stage != pairkey.StageGroup || d.pairing[id] == 0 {
		return pairkey.Key{}, false
	}
	return g.key, true
}

// advancePair starts a generation with env's peer, named who, where this
// node leads and has none in the pair's epoch, and has the next push reach
// the peer, waking the loop where push says to.
func (d *Daemon) advancePair(env *pairkey.Env, who string, push bool) {
	changed := d.changePairs(func(s *pairkey.Store) bool {
		changed, err := s.Advance(env)
		if err != nil {
			d.logf("daemon: a preshared key with %v: %v", who, err)
		}
		return changed
	})
	due := false
	d.readPairs(func(s *pairkey.Store) { due = s.Due(env) })
	if changed || due {
		if push {
			d.pushPair(env.Peer.ID)
		} else {
			d.wantPair(env.Peer.ID)
		}
	}
}

// psk is the preshared key for member n, whose announcement is ep, and what
// it is, starting the exchange of a pair key where this node leads it, and
// noting what n is given. A hint alone changes no pair.
func (d *Daemon) psk(state *log.State, n *types.NodeRecord, ep gossip.Endpoint) (pairkey.Key, pairkey.Stage) {
	env, ok := d.pairEnv(state, n, ep)
	if !ok {
		d.notePSK(n, pairkey.Key{}, pairkey.StageNone, "")
		return pairkey.Key{}, pairkey.StageNone
	}
	if !ep.HintAlone() {
		d.advancePair(env, n.Name, true)
	}
	var k pairkey.Key
	var stage pairkey.Stage
	var gen uint64
	d.readPairs(func(s *pairkey.Store) {
		k, stage = s.Key(env)
		gen = s.Generation(env)
	})
	if stage == pairkey.StagePair {
		if gk, ok := d.heldGroupKey(n.Identity); ok {
			return gk, pairkey.StageGroup
		}
	}
	what := fmt.Sprintf("the group key of epoch %d", env.Epoch)
	switch stage {
	case pairkey.StagePair:
		what = fmt.Sprintf("a pair key, generation %d", gen)
	case pairkey.StageUnknown:
		what = fmt.Sprintf("none in common: epoch %d is past what this device keeps", env.Epoch)
	}
	d.notePSK(n, k, stage, what)
	return k, stage
}

// notePSK records the key n is given and what it is, and logs a new one.
func (d *Daemon) notePSK(n *types.NodeRecord, k pairkey.Key, stage pairkey.Stage, what string) {
	d.mu.Lock()
	if d.psks == nil {
		d.psks = map[types.Identity]pskGiven{}
	}
	g, ok := d.psks[n.Identity]
	if ok && g.key == k && g.stage == stage {
		d.mu.Unlock()
		return
	}
	d.psks[n.Identity] = pskGiven{key: k, stage: stage}
	d.mu.Unlock()
	if what != "" {
		d.logf("daemon: preshared key with %s: %s", n.Name, what)
	}
}

// probePairs retries held keys when a probed tunnel is down, and checks again
// soon where a leader's commit may be taken up: on the key it had, the
// follower's taking it up cuts the tunnel until a check finds it down. There
// a probe alone says the tunnel is up: a handshake proves the leader's key,
// not the one the follower took up since.
func (d *Daemon) probePairs(checks []tunnelCheck, probed, answered []bool) {
	d.authMu.Lock()
	state, err := d.authority.TrustedState()
	d.authMu.Unlock()
	if err != nil {
		return
	}
	changed, soon := false, false
	var again []types.Identity
	for i, c := range checks {
		if !probed[i] && !c.reach.Live {
			continue
		}
		n, ok := state.Node(c.id)
		if !ok || n.Expired(d.now().Unix()) {
			continue
		}
		// Hints can recover held keys; a full announcement needs the tunnel.
		env, ok := d.pairEnvOf(state, &n)
		if !ok {
			continue
		}
		var back bool
		d.readPairs(func(s *pairkey.Store) { back = s.Back(env) })
		if c.reach.Live && !(back && probed[i] && !answered[i]) {
			if back {
				again = append(again, c.id)
			}
			continue
		}
		var flipped bool
		d.readPairs(func(s *pairkey.Store) { flipped = s.Probe(env) })
		changed = changed || flipped
		soon = soon || flipped && d.probes.misses[c.id] <= probeMissesBeforeBackoff
	}
	if changed {
		d.MarkDirty()
	}
	if len(again) > 0 {
		d.mu.Lock()
		if d.probeNow == nil {
			d.probeNow = map[types.Identity]bool{}
		}
		for _, id := range again {
			d.probeNow[id] = true
		}
		d.mu.Unlock()
	}
	if soon || len(again) > 0 {
		d.checkSoon()
	}
}

// setSigning holds announcements to the members' signing keys, as the log
// names them.
func (d *Daemon) setSigning(state *log.State) {
	keys := make(map[types.Identity]types.SigningKey, len(state.Nodes()))
	for _, n := range state.Nodes() {
		if n.Signing != nil {
			keys[n.Identity] = *n.Signing
		}
	}
	d.mu.Lock()
	changed := !maps.Equal(keys, d.signingKeys)
	d.signingKeys, d.logSchema = keys, state.Schema()
	d.mu.Unlock()
	if changed {
		d.endpoints.SetSigningKeys(keys)
	}
}

// wantPair has the next push reach id, whom an exchange waits on.
func (d *Daemon) wantPair(id types.Identity) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pairWanted == nil {
		d.pairWanted = map[types.Identity]bool{}
	}
	d.pairWanted[id] = true
}

// pushPair has the next push reach id with this node's message in their
// exchange, beside the members awake: no other that rests.
func (d *Daemon) pushPair(id types.Identity) {
	d.wantPair(id)
	d.announceSoon()
}

// takePairWanted returns the peers exchanges wait on, and forgets them.
func (d *Daemon) takePairWanted() map[types.Identity]bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.pairWanted
	d.pairWanted = nil
	return w
}

// prunePSKs forgets what peers no longer installed were given.
func (d *Daemon) prunePSKs(installed []namedPeer) {
	keep := make(map[types.Identity]bool, len(installed))
	for _, p := range installed {
		keep[p.id] = true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	maps.DeleteFunc(d.psks, func(id types.Identity, _ pskGiven) bool { return !keep[id] })
}

const (
	errNotPQ    = "runs an older juist, or has yet to catch up"
	errUnpaired = "has no pair key with this device yet"
)

// unpaired reports whether a peer's tunnel, at stage, holds no confirmed pair
// key: nothing is routed through it, and it carries juist's own traffic alone.
func unpaired(stage pairkey.Stage) bool { return stage < pairkey.StagePair }

func unpairedWhy(stage pairkey.Stage) string {
	if stage == pairkey.StageGroup {
		return errUnpaired
	}
	return errNotPQ
}

// peerUnpaired is why id's tunnel carries juist's own traffic alone, "" where
// it does not.
func (d *Daemon) peerUnpaired(id types.Identity) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if g, ok := d.psks[id]; ok && unpaired(g.stage) {
		return unpairedWhy(g.stage)
	}
	return ""
}
