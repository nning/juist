package pairkey

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

// legacyDerive is the pair key of the exchange without an ephemeral key, as
// a thief computes it.
func legacyDerive(l, f *member, gen, epoch uint64, group Key, sharedL, ctL, sharedF, ctF []byte) Key {
	tr := sha256.New()
	tr.Write(ctL)
	tr.Write(ctF)
	info := append([]byte(types.LabelPSKPair+"\x00"), network[:]...)
	info = append(append(info, l.side.WG[:]...), f.side.WG[:]...)
	info = binary.BigEndian.AppendUint64(info, gen)
	info = binary.BigEndian.AppendUint64(info, epoch)
	k, _ := hkdf.Key(sha256.New, append(append([]byte(nil), sharedL...), sharedF...), group[:], string(tr.Sum(info)), 32)
	return Key(k)
}

// Both devices stolen once a generation is in use give no way to it from
// their long-term keys and the messages recorded off the wire, and once two
// more have replaced it, neither keeps it.
func TestAStolenDeviceOpensNoEarlierGeneration(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1, 2, 3)
	l.epoch, f.epoch = 1, 1
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	offer := l.send(t, f)
	f.take(t, l, offer)
	answer := f.send(t, l)
	l.take(t, f, answer)
	f.take(t, l, l.send(t, f))
	l.take(t, f, f.send(t, l))
	first, s := f.key(l)
	if kl, _ := l.key(f); s != StagePair || kl != first {
		t.Fatal("no first generation")
	}

	seed, _ := l.store.seed(1)
	g := Group(seed, 1, l.side.WG, f.side.WG)
	sl, _ := f.keys.Decapsulate(offer.CT)
	sf, _ := l.keys.Decapsulate(answer.CT)
	if legacyDerive(l, f, 1, 1, g, sl, offer.CT, sf, answer.CT) == first ||
		deriveMLKEM(network, l.side.WG, f.side.WG, 1, 1, g, sl, offer.CT, offer.EK, sf, answer.CT) == first {
		t.Fatal("the long-term keys and the recorded messages give the generation in use")
	}

	for e := uint64(2); e <= 3; e++ {
		l.epoch, f.epoch = e, e
		exchange(t, l, f)
	}
	for _, m := range []*member{l, f} {
		b, err := m.store.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, first[:]) {
			t.Error("a store keeps a generation two others replaced")
		}
	}
}

// A leader restarted between its offer and the follower's answer has lost
// the offer's ephemeral key, which is never kept: the answer moves nothing,
// both stay on the key they share, and the next generation is reached past
// the one dropped.
func TestARestartBetweenOfferAndAnswerStartsTheGenerationOver(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1, 2)
	l.epoch, f.epoch = 1, 1
	exchange(t, l, f)
	l.epoch, f.epoch = 2, 2
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	f.take(t, l, l.send(t, f))
	b, err := l.store.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if l.store, err = DecodeStore(b); err != nil {
		t.Fatal(err)
	}
	before, _ := f.key(l)
	l.take(t, f, f.send(t, l))
	if k, _ := l.key(f); k != before || l.store.Generation(l.env(f)) != 1 {
		t.Fatalf("the restarted leader took an answer to an offer it no longer holds: generation %d",
			l.store.Generation(l.env(f)))
	}
	if m := l.send(t, f); m.Check != nil {
		t.Fatal("the restarted leader commits to the generation it dropped")
	}
	for range 2 {
		exchange(t, l, f)
	}
	kl, sl := l.key(f)
	kf, _ := f.key(l)
	if sl != StagePair || kl != kf || kl == before || l.store.Generations()[f.side.WG] != 3 {
		t.Fatalf("after the restart: %v, apart %v, generation %d", sl, kl != kf, l.store.Generations()[f.side.WG])
	}
}

// olderMsg is [Msg] as a build before [types.SchemaPairFS] decodes it.
type olderMsg struct {
	From    types.Identity `cbor:"1,keyasint"`
	To      types.Identity `cbor:"2,keyasint"`
	Store   uint64         `cbor:"3,keyasint"`
	ToStore uint64         `cbor:"9,keyasint"`
	FromWG  types.WGKey    `cbor:"10,keyasint"`
	ToWG    types.WGKey    `cbor:"11,keyasint"`
	Gen     uint64         `cbor:"4,keyasint,omitempty"`
	Epoch   uint64         `cbor:"5,keyasint,omitempty"`
	CT      []byte         `cbor:"6,keyasint,omitempty"`
	Check   []byte         `cbor:"7,keyasint,omitempty"`
	Use     uint64         `cbor:"8,keyasint,omitempty"`
	MLDSA   *types.PQSig   `cbor:"22,keyasint,omitempty"`
	Sig     types.Sig      `cbor:"23,keyasint"`
}

// relay passes one message from one member to the other, failing where
// the receiver's build could not decode it.
func relay(t *testing.T, from, to *member) {
	t.Helper()
	m := from.send(t, to)
	if to.build < types.SchemaPairFS {
		b, err := encMode.Marshal(&m)
		if err != nil {
			t.Fatal(err)
		}
		dec, err := types.StrictDecOptions(4, 16, 16).DecMode()
		if err != nil {
			t.Fatal(err)
		}
		if err := dec.Unmarshal(b, new(olderMsg)); err != nil {
			t.Fatalf("a message an older build cannot read: %v", err)
		}
	}
	to.take(t, from, m)
}

func onEphemeral(m, peer *member) bool {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	return m.store.pair(m.env(peer), false).Cur.Ephemeral
}

// A pair with a build from before the ephemeral exchange, on either side,
// keeps the exchange it has, sent nothing that build cannot read; once that
// build is updated, the generation is replaced by one with a key drawn for
// it.
func TestAnOlderBuildKeepsTheExchangeItHas(t *testing.T) {
	for _, older := range []string{"leader", "follower"} {
		t.Run(older, func(t *testing.T) {
			group, _ := secrets.NewSecret()
			l, f := pair(t, group, 1)
			old := l
			if older == "follower" {
				old = f
			}
			old.build = types.SchemaPairFS - 1
			round := func() {
				if _, err := l.store.Advance(l.env(f)); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					relay(t, l, f)
					relay(t, f, l)
				}
			}
			round()
			kl, sl := l.key(f)
			if kf, _ := f.key(l); sl != StagePair || kl != kf || onEphemeral(l, f) || onEphemeral(f, l) {
				t.Fatalf("with an older build: %v, apart %v, ephemeral %v", sl, kl != kf, onEphemeral(l, f))
			}
			old.build = types.CurrentSchema
			round()
			kl2, sl := l.key(f)
			if kf, _ := f.key(l); sl != StagePair || kl2 != kf || kl2 == kl || !onEphemeral(l, f) || !onEphemeral(f, l) {
				t.Fatalf("once updated: %v, apart %v, moved %v, ephemeral %v", sl, kl2 != kf, kl2 != kl, onEphemeral(l, f))
			}
		})
	}
}

// Two builds with the ephemeral exchange are not taken to the older one: a
// follower does not answer an offer without a key drawn for it, as from a
// leader that holds its announcement from before its update, nor can one be
// stripped from an offer; in a network at SchemaPairFS no pair makes a
// generation without one.
func TestTwoNewerBuildsAreNotTakenToTheOlderExchange(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1)
	f.build = types.SchemaPairFS - 1
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	stale := l.send(t, f)
	f.build = types.CurrentSchema
	if stale.EK != nil {
		t.Fatal("an offer to an older build carries a key it cannot read")
	}
	if f.take(t, l, stale); f.send(t, l).CT != nil {
		t.Fatal("a follower answered an offer of the older exchange from a newer build")
	}
	if _, s := f.key(l); s != StageGroup {
		t.Fatalf("the follower moved to the %v", s)
	}

	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	offer := l.send(t, f)
	if offer.EK == nil {
		t.Fatal("the leader kept its offer of the older exchange")
	}
	stripped := offer
	stripped.EK = nil
	key := l.priv.SigningKeyAt(l.schema)
	if err := stripped.Verify(network, &key); err == nil {
		t.Fatal("an offer stripped of its key verified")
	}
	f.take(t, l, offer)
	l.take(t, f, f.send(t, l))
	f.take(t, l, l.send(t, f))
	l.take(t, f, f.send(t, l))
	kl, sl := l.key(f)
	if kf, _ := f.key(l); sl != StagePair || kl != kf || !onEphemeral(l, f) || !onEphemeral(f, l) {
		t.Fatalf("after the announcement: %v, apart %v, ephemeral %v", sl, kl != kf, onEphemeral(l, f))
	}

	t.Run("network at SchemaPairFS", func(t *testing.T) {
		l, f := pair(t, group, 1)
		l.schema, f.schema = types.SchemaPairFS, types.SchemaPairFS
		f.build = types.SchemaPairFS - 1
		if _, err := l.store.Advance(l.env(f)); err != nil {
			t.Fatal(err)
		}
		if said := l.store.Describe(l.env(f)); l.send(t, f).CT != nil || strings.Contains(said, "offering") {
			t.Fatalf("a leader offered the older exchange in a network at %v: %s", types.SchemaPairFS, said)
		}
		f.build, l.build = types.CurrentSchema, types.SchemaPairFS-1
		l.schema = types.SchemaPairFS - 1
		if _, err := l.store.Advance(l.env(f)); err != nil {
			t.Fatal(err)
		}
		if f.take(t, l, l.send(t, f)); f.send(t, l).CT != nil {
			t.Fatalf("a follower answered the older exchange in a network at %v", types.SchemaPairFS)
		}
	})
}
