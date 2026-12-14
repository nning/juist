package pairkey

import (
	"crypto/mlkem"
	"testing"

	"github.com/nning/juist/internal/frodokem"
	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

// cutOver puts both members in a network past the cut-over.
func cutOver(ms ...*member) {
	for _, m := range ms {
		m.schema = types.SchemaMLDSA87
	}
}

func encodedSize(t *testing.T, m Msg) int {
	t.Helper()
	b, err := encMode.Marshal(&m)
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

// Past the cut-over a generation seals to the follower's recipient key and
// takes an ML-KEM-1024 and a FrodoKEM-976 secret besides.
func TestPastTheCutOverAPairTakesThreeSecrets(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1)
	cutOver(l, f)
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	offer := l.send(t, f)
	if len(offer.CT) != hybridEncSize || len(offer.EK) != mlkem.EncapsulationKeySize1024 ||
		len(offer.FrodoEK) != frodokem.EncapsulationKeySize {
		t.Fatalf("an offer of %d, %d and %d bytes", len(offer.CT), len(offer.EK), len(offer.FrodoEK))
	}
	f.take(t, l, offer)
	answer := f.send(t, l)
	if len(answer.CT) != mlkem.CiphertextSize1024 || len(answer.FrodoCT) != frodokem.CiphertextSize || answer.EK != nil {
		t.Fatalf("an answer of %d and %d bytes", len(answer.CT), len(answer.FrodoCT))
	}
	t.Logf("offer %d bytes, answer %d", encodedSize(t, offer), encodedSize(t, answer))
	l.take(t, f, answer)
	f.take(t, l, l.send(t, f))
	l.take(t, f, f.send(t, l))
	kl, sl := l.key(f)
	kf, sf := f.key(l)
	if sl != StagePair || sf != StagePair || kl != kf {
		t.Fatalf("after an exchange: %v and %v, equal %v", sl, sf, kl == kf)
	}
	if !onKEMs(l, f) || !onKEMs(f, l) {
		t.Fatal("the generation in use is not of the exchange past the cut-over")
	}

	// A third member's recipient key opens another secret from the seal.
	info := sealInfo(network, l.side.WG, f.side.WG)
	want, err := unseal(f.keys.HPKE(), offer.CT, info)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := unseal(newMember(t, group, 1).keys.HPKE(), offer.CT, info); string(got) == string(want) {
		t.Fatal("a third member opened the seal")
	}
}

func onKEMs(m, peer *member) bool {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	return m.store.pair(m.env(peer), false).Cur.KEMs
}

// The preshared key changes with each KEM's secret alone: it holds while
// any one of the three does.
func TestThePresharedKeyChangesWithEachSecret(t *testing.T) {
	var l, f types.WGKey
	l[0], f[0] = 1, 2
	group := Key{9}
	secret := func(b byte, n int) []byte {
		s := make([]byte, n)
		for i := range s {
			s[i] = b
		}
		return s
	}
	sealed, shared, frodo := secret(1, 32), secret(2, 32), secret(3, frodokem.SharedKeySize)
	enc, ek, frodoEK := secret(4, hybridEncSize), secret(5, mlkem.EncapsulationKeySize1024), secret(6, 64)
	ct, frodoCT := secret(7, mlkem.CiphertextSize1024), secret(8, 64)
	k := deriveKEMs(network, l, f, 1, 1, group, sealed, shared, frodo, enc, ek, frodoEK, ct, frodoCT)
	for name, s := range map[string][]byte{"the sealed secret": sealed, "the ML-KEM secret": shared, "the FrodoKEM secret": frodo} {
		s[0] ^= 1
		if deriveKEMs(network, l, f, 1, 1, group, sealed, shared, frodo, enc, ek, frodoEK, ct, frodoCT) == k {
			t.Errorf("the key does not change with %s", name)
		}
		s[0] ^= 1
	}
	if deriveKEMs(network, l, f, 1, 1, Key{8}, sealed, shared, frodo, enc, ek, frodoEK, ct, frodoCT) == k {
		t.Error("the key does not change with the group key")
	}
	if deriveKEMs(network, l, f, 1, 1, group, sealed, shared, frodo, enc, ek, frodoEK, ct, secret(9, 64)) == k {
		t.Error("the key does not change with the transcript")
	}
}

// The key a pair takes up is the one derived from the exchange's three
// secrets and its transcript, each opened anew from the messages.
func TestTheAgreedKeyTakesEachSecret(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1)
	cutOver(l, f)
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	offer := l.send(t, f)
	l.store.mu.Lock()
	pend := *l.store.pair(l.env(f), false).Pend
	l.store.mu.Unlock()
	f.take(t, l, offer)
	answer := f.send(t, l)
	l.take(t, f, answer)

	sealed, err := unseal(f.keys.HPKE(), offer.CT, sealInfo(network, l.side.WG, f.side.WG))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := pend.dk1024.Decapsulate(answer.CT)
	if err != nil {
		t.Fatal(err)
	}
	frodo, err := pend.frodo.Decapsulate(answer.FrodoCT)
	if err != nil {
		t.Fatal(err)
	}
	seed, ok := l.store.seed(offer.Epoch)
	if !ok {
		t.Fatal("no group secret for the offer's epoch")
	}
	want := deriveKEMs(network, l.side.WG, f.side.WG, offer.Gen, offer.Epoch, Group(seed, offer.Epoch, l.side.WG, f.side.WG),
		sealed, shared, frodo, offer.CT, offer.EK, offer.FrodoEK, answer.CT, answer.FrodoCT)
	f.take(t, l, l.send(t, f))
	l.take(t, f, f.send(t, l))
	if k, stage := l.key(f); stage != StagePair || k != want {
		t.Fatalf("the key taken up (%v) is not the one derived over the exchange's secrets and transcript", stage)
	}
}

// A generation of the exchange below the cut-over is replaced once the
// network is past it, and the follower refuses an offer of the older one.
func TestTheCutOverReplacesTheOlderExchange(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1)
	l.schema, f.schema = types.SchemaNewKeys, types.SchemaNewKeys
	exchange(t, l, f)
	before, _ := l.key(f)
	if !onEphemeral(l, f) || onKEMs(l, f) {
		t.Fatal("no generation of the exchange below the cut-over")
	}

	// A leader not yet across offers the older exchange; the follower
	// across refuses it.
	f.schema = types.SchemaMLDSA87
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	l.store.pairs[f.side.WG].redo = true
	l.store.pairs[f.side.WG].paced = l.store.pairs[f.side.WG].paced.Add(-Pace)
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	offer := l.send(t, f)
	if offer.CT == nil || offer.FrodoEK != nil {
		t.Fatal("the leader below the cut-over offered no generation of the older exchange")
	}
	f.take(t, l, offer)
	if f.send(t, l).CT != nil {
		t.Fatal("a follower past the cut-over answered an offer of the older exchange")
	}

	l.schema = types.SchemaMLDSA87
	l.store.pairs[f.side.WG].Pend = nil
	exchange(t, l, f)
	kl, sl := l.key(f)
	kf, _ := f.key(l)
	if sl != StagePair || kl != kf || kl == before || !onKEMs(l, f) || !onKEMs(f, l) {
		t.Fatalf("after the cut-over: %v, equal %v, new %v, three secrets %v", sl, kl == kf, kl != before, onKEMs(l, f))
	}
}
