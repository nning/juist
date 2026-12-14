package pairkey

import (
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mlkem"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/nning/juist/internal/frodokem"
	"github.com/nning/juist/types"
)

// An Env is what a pair's state is read against: the log's view of both
// members now, the peer's announcement, and this node's ML-KEM key.
type Env struct {
	Network types.Hash
	Self    Side
	Peer    Side

	// PeerMLKEM and PeerHybrid are the peer's ML-KEM and recipient keys
	// as the log names them.
	PeerMLKEM  types.MLKEMKey
	PeerHybrid *types.HybridKey

	// PeerSigning is the peer's signing key as the log names it, which its
	// messages are held to.
	PeerSigning *types.SigningKey

	// PeerStore is the store the peer's announcement names; a pair key made
	// with another is dropped.
	PeerStore uint64

	// Epoch is the pair's: the lower of the epochs the two announce, so the
	// one both hold.
	Epoch uint64

	// PeerSchema is the newest schema the peer's build announces, Schema
	// the network's: see [types.SchemaPairFS].
	PeerSchema types.SchemaVersion
	Schema     types.SchemaVersion

	// Decap opens a ciphertext sealed to this node's ML-KEM key, Hybrid
	// is its recipient key.
	Decap  func(ct []byte) ([]byte, error)
	Hybrid hpke.PrivateKey

	// Now is the time, which paces how often a pair starts or answers a
	// generation.
	Now time.Time
}

// Pace is the least time between two generations a pair starts or answers:
// what a peer can make this node encapsulate and write.
const Pace = 5 * time.Second

func (e *Env) leads() bool { return Leads(e.Self.WG, e.Peer.WG) }

// kems reports whether a generation takes three secrets, as past the
// cut-over; ephemeral whether, below it, a generation draws a key the leader
// forgets, and legacy whether one without is still made.
func (e *Env) kems() bool      { return e.Schema >= types.SchemaMLDSA87 }
func (e *Env) ephemeral() bool { return !e.kems() && e.PeerSchema >= types.SchemaPairFS }
func (e *Env) legacy() bool    { return !e.kems() && !e.ephemeral() && e.Schema < types.SchemaPairFS }

// level ranks the exchanges: a generation of a lower one than env takes is
// replaced, and an offer of one refused.
func (e *Env) level() int {
	switch {
	case e.kems():
		return 2
	case e.legacy():
		return 0
	}
	return 1
}

// A Gen is a generation of a pair key: its number, the epoch whose group key
// it mixes in, and the key. N zero is the group key. A follower's carries its
// ciphertexts until the leader commits to it. Ephemeral says the follower
// encapsulated to a key the leader drew for the generation, KEMs that the
// generation takes three secrets.
type Gen struct {
	N         uint64 `cbor:"1,keyasint,omitempty"`
	Epoch     uint64 `cbor:"2,keyasint,omitempty"`
	Key       Key    `cbor:"3,keyasint"`
	CT        []byte `cbor:"4,keyasint,omitempty"`
	Ephemeral bool   `cbor:"5,keyasint,omitempty"`
	KEMs      bool   `cbor:"6,keyasint,omitempty"`
	FrodoCT   []byte `cbor:"7,keyasint,omitempty"`
}

func (g *Gen) level() int {
	switch {
	case g.KEMs:
		return 2
	case g.Ephemeral:
		return 1
	}
	return 0
}

// An offer is a leader's generation waiting for the follower's ciphertext.
// EK is the key drawn for it, nil in the older exchange, and FrodoEK the
// FrodoKEM key beside it past the cut-over; the keys that open what is
// sealed to them are never kept, so a restart drops the offer.
type offer struct {
	N       uint64 `cbor:"1,keyasint"`
	Epoch   uint64 `cbor:"2,keyasint"`
	CT      []byte `cbor:"3,keyasint"`
	Shared  []byte `cbor:"4,keyasint"`
	EK      []byte `cbor:"5,keyasint,omitempty"`
	FrodoEK []byte `cbor:"6,keyasint,omitempty"`
	dk      *mlkem.DecapsulationKey768
	dk1024  *mlkem.DecapsulationKey1024
	frodo   *frodokem.DecapsulationKey
}

// fits reports whether o is of the exchange env takes, and can be taken.
func (o *offer) fits(env *Env) bool {
	switch {
	case o.FrodoEK != nil:
		return env.kems() && o.dk1024 != nil && o.frodo != nil
	case o.EK != nil:
		return env.ephemeral() && o.dk != nil
	}
	return env.legacy()
}

// A Pair is this node's side of the exchange with one peer, bound to both
// members' WireGuard keys and the peer's store: a change in any starts it
// over. An identity rotation keeps it, so a member that slept through one
// still reaches the rotated device.
//
// The leader offers a generation, with a key drawn for it where both builds
// have the exchange with one ([types.SchemaPairFS]), the follower answers
// it, the leader commits to it and the follower takes it up; each moves
// only on the other's confirmation that it derived the same key. The
// follower uses one key, the last it took up, so a lost message leaves the
// leader alone unsure, and it tries the key it had while its commit is
// unconfirmed and the session gone ([Pair.probe]), until the follower's
// message says it took the commit up: every key either side may use is a
// pair key or the group key, never none.
type Pair struct {
	Self      types.WGKey `cbor:"1,keyasint"`
	Peer      types.WGKey `cbor:"2,keyasint"`
	PeerStore uint64      `cbor:"3,keyasint"`

	Cur Gen `cbor:"4,keyasint"`

	// Leader: Next is committed to and not yet confirmed, Pend offered,
	// Last the newest generation started, and Flip says it is back on Cur
	// while Next is unconfirmed; Flip is not kept, as it tells the peer
	// nothing.
	Next *Gen   `cbor:"5,keyasint,omitempty"`
	Pend *offer `cbor:"6,keyasint,omitempty"`
	Last uint64 `cbor:"7,keyasint,omitempty"`
	Flip bool   `cbor:"-"`

	// Follower: Offered is answered and not yet committed to.
	Offered *Gen `cbor:"9,keyasint,omitempty"`

	// Prev is the pair key Cur replaced, which the peer may still be on.
	Prev *Gen `cbor:"10,keyasint,omitempty"`

	// paced is when this side last started or answered a generation, and
	// redo has the leader start one, the follower saying it uses another;
	// putOff says the follower let an offer wait out the pace, which only
	// another log sync with the leader brings again.
	paced  time.Time
	redo   bool
	putOff bool
}

// pacing reports whether a generation may not be started or answered at now.
func (p *Pair) pacing(now time.Time) bool {
	return !p.paced.IsZero() && now.Sub(p.paced) < Pace && now.After(p.paced)
}

// use makes g the generation in use.
func (p *Pair) use(g Gen) {
	if p.Cur.N != 0 {
		prev := p.Cur
		p.Prev = &prev
	}
	g.CT, g.FrodoCT = nil, nil
	p.Cur = g
}

func (p *Pair) boundTo(env *Env) bool {
	return p.Self == env.Self.WG && p.Peer == env.Peer.WG && p.PeerStore == env.PeerStore
}

// key is the preshared key for the peer, and what it is; seed reads the
// group key's seed for an epoch.
func (p *Pair) key(env *Env, seed func(uint64) ([32]byte, bool)) (Key, Stage) {
	g := p.Cur
	if p.Next != nil && !p.Flip {
		g = *p.Next
	}
	if g.N != 0 {
		return g.Key, StagePair
	}
	s, ok := seed(env.Epoch)
	if !ok {
		return Unknown, StageUnknown
	}
	return Group(s, env.Epoch, env.Self.WG, env.Peer.WG), StageGroup
}

// advance starts a generation where the leader has none in the pair's
// epoch, reporting whether it did.
func (p *Pair) advance(env *Env, seed func(uint64) ([32]byte, bool)) (bool, error) {
	dropped := p.dropUnfit(env)
	switch {
	case !env.leads() || p.Next != nil || !env.kems() && !env.ephemeral() && !env.legacy():
		return dropped, nil
	case p.Pend != nil && p.Pend.Epoch >= env.Epoch:
		return dropped, nil
	case p.Pend == nil && p.Cur.N != 0 && p.Cur.Epoch >= env.Epoch && !p.redo && p.Cur.level() >= env.level():
		return dropped, nil
	}
	if _, ok := seed(env.Epoch); !ok || p.pacing(env.Now) || max(p.Last, p.Cur.N) == math.MaxUint64 {
		return dropped, nil
	}
	o, err := newOffer(env)
	if err != nil {
		return dropped, err
	}
	p.Last = max(p.Last, p.Cur.N) + 1
	o.N = p.Last
	p.Pend, p.paced, p.redo = o, env.Now, false
	return true, nil
}

// newOffer draws what a generation's offer carries, for the exchange env
// takes.
func newOffer(env *Env) (*offer, error) {
	o := &offer{Epoch: env.Epoch}
	var err error
	if env.kems() {
		if o.Shared, o.CT, err = seal(env.PeerHybrid, sealInfo(env.Network, env.Self.WG, env.Peer.WG)); err != nil {
			return nil, err
		}
		if o.dk1024, err = mlkem.GenerateKey1024(); err != nil {
			return nil, fmt.Errorf("pairkey: drawing a key: %w", err)
		}
		if o.frodo, err = frodokem.GenerateKey(); err != nil {
			return nil, fmt.Errorf("pairkey: drawing a key: %w", err)
		}
		o.EK, o.FrodoEK = o.dk1024.EncapsulationKey().Bytes(), o.frodo.EncapsulationKey()
		return o, nil
	}
	if o.Shared, o.CT, err = encapsulate(env.PeerMLKEM[:]); err != nil {
		return nil, err
	}
	if env.ephemeral() {
		if o.dk, err = mlkem.GenerateKey768(); err != nil {
			return nil, fmt.Errorf("pairkey: drawing a key: %w", err)
		}
		o.EK = o.dk.EncapsulationKey().Bytes()
	}
	return o, nil
}

// dropUnfit drops an offer of an exchange env no longer takes, as where the
// peer's announcement changed, reporting whether it did.
func (p *Pair) dropUnfit(env *Env) bool {
	if p.Pend == nil || p.Pend.fits(env) {
		return false
	}
	p.Pend = nil
	return true
}

// outgoing is this side's message to the peer, unsigned.
func (p *Pair) outgoing(env *Env, store uint64) Msg {
	m := Msg{From: env.Self.ID, To: env.Peer.ID, Store: store, ToStore: env.PeerStore, FromWG: env.Self.WG,
		ToWG: env.Peer.WG, Gen: p.Cur.N, Use: p.Cur.N}
	switch {
	case env.leads() && p.Next != nil:
		m.Gen, m.Epoch, m.Use, m.Check = p.Next.N, p.Next.Epoch, p.Next.N, check(p.Next.Key, roleLeader)
	case env.leads() && p.Pend != nil && p.Pend.fits(env):
		m.Gen, m.Epoch, m.CT, m.EK = p.Pend.N, p.Pend.Epoch, slices.Clone(p.Pend.CT), slices.Clone(p.Pend.EK)
		m.FrodoEK = slices.Clone(p.Pend.FrodoEK)
	case !env.leads() && p.Offered != nil:
		m.Gen, m.Epoch, m.CT, m.Check = p.Offered.N, p.Offered.Epoch, slices.Clone(p.Offered.CT),
			check(p.Offered.Key, roleFollower)
		m.FrodoCT = slices.Clone(p.Offered.FrodoCT)
	}
	return m
}

// take moves on the peer's message, verified and addressed to this pair,
// reporting whether anything changed.
func (p *Pair) take(env *Env, m *Msg, seed func(uint64) ([32]byte, bool)) (bool, error) {
	if env.leads() {
		return p.takeAsLeader(env, m, seed)
	}
	return p.takeAsFollower(env, m, seed)
}

func (p *Pair) takeAsLeader(env *Env, m *Msg, seed func(uint64) ([32]byte, bool)) (bool, error) {
	changed := p.dropUnfit(env)
	// A follower on a generation this side did not commit to, as after
	// either side started the pair over, has the next one start past it.
	if last := max(p.Last, m.Gen, m.Use); last != p.Last {
		p.Last, changed = last, true
	}
	// Past it, or on none: a follower behind it says something stale.
	if p.Next == nil && p.Pend == nil && (m.Use > p.Cur.N || m.Use == 0 && p.Cur.N != 0) {
		p.redo = true
	}
	if o := p.Pend; o != nil && m.Gen == o.N && m.CT != nil {
		p.Pend, changed = nil, true
		s, ok := seed(o.Epoch)
		if !ok {
			return true, fmt.Errorf("pairkey: no longer holding epoch %d, which generation %d mixes in", o.Epoch, o.N)
		}
		k, err := o.answered(env, Group(s, o.Epoch, env.Self.WG, env.Peer.WG), m)
		if err != nil {
			return true, err
		}
		if !hmac.Equal(m.Check, check(k, roleFollower)) {
			return true, fmt.Errorf("pairkey: the peer derived another key for generation %d", o.N)
		}
		p.Next, p.Flip = &Gen{N: o.N, Epoch: o.Epoch, Key: k, Ephemeral: o.EK != nil, KEMs: o.FrodoEK != nil}, false
	}
	if p.Next != nil && m.Use == p.Next.N {
		p.use(*p.Next)
		p.Next, p.Flip, changed = nil, false, true
	}
	return changed, nil
}

// answered is the key of the generation o, as the follower's answer m
// carries it.
func (o *offer) answered(env *Env, group Key, m *Msg) (Key, error) {
	if (o.FrodoEK != nil) != (m.FrodoCT != nil) {
		return Key{}, fmt.Errorf("pairkey: an answer to generation %d of another exchange", o.N)
	}
	if o.FrodoEK != nil {
		shared, err := o.dk1024.Decapsulate(m.CT)
		if err != nil {
			return Key{}, fmt.Errorf("pairkey: opening the peer's ciphertext: %w", err)
		}
		frodo, err := o.frodo.Decapsulate(m.FrodoCT)
		if err != nil {
			return Key{}, fmt.Errorf("pairkey: opening the peer's ciphertext: %w", err)
		}
		return deriveKEMs(env.Network, env.Self.WG, env.Peer.WG, o.N, o.Epoch, group, o.Shared, shared, frodo,
			o.CT, o.EK, o.FrodoEK, m.CT, m.FrodoCT), nil
	}
	open := env.Decap
	if o.EK != nil {
		open = o.dk.Decapsulate
	}
	shared, err := open(m.CT)
	if err != nil {
		return Key{}, fmt.Errorf("pairkey: opening the peer's ciphertext: %w", err)
	}
	return deriveMLKEM(env.Network, env.Self.WG, env.Peer.WG, o.N, o.Epoch, group, o.Shared, o.CT, o.EK, shared, m.CT), nil
}

func (p *Pair) takeAsFollower(env *Env, m *Msg, seed func(uint64) ([32]byte, bool)) (bool, error) {
	changed := false
	// An offer of an exchange below the one env takes is refused: a
	// downgrade.
	level := 0
	switch {
	case m.FrodoEK != nil:
		level = 2
	case m.EK != nil:
		level = 1
	}
	offer := m.CT != nil && m.Gen > p.Cur.N && (p.Offered == nil || m.Gen > p.Offered.N) && level >= env.level()
	if offer && p.pacing(env.Now) {
		p.putOff = true
	}
	if offer && !p.pacing(env.Now) {
		if m.Epoch == 0 {
			return false, errors.New("pairkey: an offer mixing in no epoch")
		}
		s, ok := seed(m.Epoch)
		if !ok {
			return false, fmt.Errorf("pairkey: an offer mixing in epoch %d, which this node does not hold", m.Epoch)
		}
		g, err := answer(env, Group(s, m.Epoch, env.Self.WG, env.Peer.WG), m)
		if err != nil {
			return false, err
		}
		p.Offered, p.paced, p.putOff, changed = g, env.Now, false, true
	}
	if o := p.Offered; o != nil && m.Use == o.N && hmac.Equal(m.Check, check(o.Key, roleLeader)) {
		p.use(*o)
		p.Offered, changed = nil, true
	}
	return changed, nil
}

// answer is the follower's generation for the offer m.
func answer(env *Env, group Key, m *Msg) (*Gen, error) {
	g := &Gen{N: m.Gen, Epoch: m.Epoch, Ephemeral: m.EK != nil, KEMs: m.FrodoEK != nil}
	if g.KEMs {
		sealed, err := unseal(env.Hybrid, m.CT, sealInfo(env.Network, env.Peer.WG, env.Self.WG))
		if err != nil {
			return nil, err
		}
		shared, ct, err := encapsulate(m.EK)
		if err != nil {
			return nil, err
		}
		frodo, frodoCT, err := frodokem.Encapsulate(m.FrodoEK)
		if err != nil {
			return nil, fmt.Errorf("pairkey: the peer's FrodoKEM key: %w", err)
		}
		g.Key = deriveKEMs(env.Network, env.Peer.WG, env.Self.WG, m.Gen, m.Epoch, group, sealed, shared, frodo,
			m.CT, m.EK, m.FrodoEK, ct, frodoCT)
		g.CT, g.FrodoCT = ct, frodoCT
		return g, nil
	}
	sharedL, err := env.Decap(m.CT)
	if err != nil {
		return nil, fmt.Errorf("pairkey: opening the peer's ciphertext: %w", err)
	}
	to := env.PeerMLKEM[:]
	if m.EK != nil {
		to = m.EK
	}
	sharedF, ct, err := encapsulate(to)
	if err != nil {
		return nil, err
	}
	g.Key = deriveMLKEM(env.Network, env.Peer.WG, env.Self.WG, m.Gen, m.Epoch, group, sharedL, m.CT, m.EK, sharedF, ct)
	g.CT = ct
	return g, nil
}

// held is the pair key both sides have taken up, if any, and every pair key
// either may be on.
func (p *Pair) held() (agreed Key, ok bool, all []Key) {
	for _, g := range []*Gen{&p.Cur, p.Next, p.Prev} {
		if g != nil && g.N != 0 {
			all = append(all, g.Key)
		}
	}
	return p.Cur.Key, p.Cur.N != 0, all
}

// due reports, once, whether the follower put off an offer it may now
// answer.
func (p *Pair) due(now time.Time) bool {
	if !p.putOff || p.pacing(now) {
		return false
	}
	p.putOff = false
	return true
}

func (p *Pair) describe(env *Env) string {
	gen := func(g *Gen) string { return fmt.Sprintf("%d of epoch %d", g.N, g.Epoch) }
	role := "follower"
	if env.leads() {
		role = "leader"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s in epoch %d, using generation %s", role, env.Epoch, gen(&p.Cur))
	if p.Next != nil {
		fmt.Fprintf(&b, ", committed to %s", gen(p.Next))
		if p.Flip {
			b.WriteString(" (probing the one before)")
		}
	}
	if p.Pend != nil {
		fmt.Fprintf(&b, ", offering %d of epoch %d", p.Pend.N, p.Pend.Epoch)
	}
	if p.Offered != nil {
		fmt.Fprintf(&b, ", answered %s", gen(p.Offered))
	}
	if p.putOff {
		b.WriteString(", an offer put off")
	}
	if !p.paced.IsZero() {
		fmt.Fprintf(&b, ", paced %v ago", env.Now.Sub(p.paced).Round(time.Millisecond))
	}
	return b.String()
}

// probe has a leader whose commit is unconfirmed, and whose tunnel to the
// peer is down, try the other key: the follower uses one of the two.
func (p *Pair) probe() bool {
	if p.Next == nil {
		return false
	}
	p.Flip = !p.Flip
	return true
}

func (p *Pair) validate() error {
	for _, g := range []*Gen{&p.Cur, p.Next, p.Offered, p.Prev} {
		if g == nil {
			continue
		}
		ct := mlkem.CiphertextSize768
		if g.KEMs {
			ct = mlkem.CiphertextSize1024
		}
		if g.CT != nil && len(g.CT) != ct || g.FrodoCT != nil && (!g.KEMs || len(g.FrodoCT) != frodokem.CiphertextSize) ||
			g.N != 0 && g.Key.IsZero() {
			return fmt.Errorf("pairkey: a malformed generation with %v", p.Peer)
		}
	}
	if o := p.Pend; o != nil {
		ct, ek := mlkem.CiphertextSize768, mlkem.EncapsulationKeySize768
		if o.FrodoEK != nil {
			ct, ek = hybridEncSize, mlkem.EncapsulationKeySize1024
		}
		if len(o.CT) != ct || len(o.Shared) != 32 || o.N == 0 || o.EK != nil && len(o.EK) != ek ||
			o.FrodoEK != nil && (o.EK == nil || len(o.FrodoEK) != frodokem.EncapsulationKeySize) {
			return fmt.Errorf("pairkey: a malformed offer to %v", p.Peer)
		}
	}
	return nil
}
