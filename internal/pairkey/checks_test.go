package pairkey

import (
	"testing"

	"github.com/nning/juist/trust/secrets"
)

// A message whose Ed25519 signature is damaged is refused, though its ML-DSA
// one holds (pairkey.pvl: one signature, both halves checked).
func TestAMessageWithADamagedEd25519SignatureIsRefused(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1)
	m := l.send(t, f)
	m.Sig[0] ^= 1
	if err := m.Verify(network, new(l.priv.SigningKeyAt(l.schema))); err == nil {
		t.Fatal("a message with a damaged Ed25519 signature verified")
	}
}

// A message that names another sender, recipient or store than the pair's
// moves nothing (pairkey.pvl: =wgL, =wgF).
func TestAMessageNotBetweenThePairMovesNothing(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1)
	third := newMember(t, group, 1)
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	offer := l.send(t, f)
	for name, change := range map[string]func(*Msg){
		"another sender":            func(m *Msg) { m.From = third.side.ID },
		"another recipient":         func(m *Msg) { m.To = third.side.ID },
		"another store of the peer": func(m *Msg) { m.Store++ },
		"another store here":        func(m *Msg) { m.ToStore++ },
		"another sender's key":      func(m *Msg) { m.FromWG = third.side.WG },
		"another recipient's key":   func(m *Msg) { m.ToWG = third.side.WG },
	} {
		m := offer
		change(&m)
		if changed, err := f.store.Take(f.env(l), &m); changed || err != nil {
			t.Errorf("an offer naming %s: changed %v, %v", name, changed, err)
		}
	}
	if changed, err := f.store.Take(f.env(l), &offer); !changed || err != nil {
		t.Fatalf("the offer as sent: changed %v, %v", changed, err)
	}
}

// A leader commits to no key whose check the follower's answer does not
// carry (pairkey.pvl: chk = check(k, roleFollower)).
func TestALeaderCommitsOnlyToAnAnswerThatChecks(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1)
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	f.take(t, l, l.send(t, f))
	answer := f.send(t, l)
	answer.Check[0] ^= 1
	if _, err := l.store.Take(l.env(f), &answer); err == nil {
		t.Fatal("the leader took an answer whose check does not hold")
	}
	if commit := l.send(t, f); commit.Check != nil {
		t.Fatal("the leader committed to a key the follower did not check")
	}
}

// A follower takes up no key on a commit whose check does not hold, nor on
// one naming another generation (pairkey.pvl: =gen, chk = check(k,
// roleLeader)).
func TestAFollowerTakesUpOnlyACommitThatChecks(t *testing.T) {
	group, _ := secrets.NewSecret()
	l, f := pair(t, group, 1)
	if _, err := l.store.Advance(l.env(f)); err != nil {
		t.Fatal(err)
	}
	f.take(t, l, l.send(t, f))
	l.take(t, f, f.send(t, l))
	commit := l.send(t, f)
	before, _ := f.key(l)
	for name, change := range map[string]func(*Msg){
		"a check that does not hold": func(m *Msg) { m.Check = append([]byte{m.Check[0] ^ 1}, m.Check[1:]...) },
		"another generation":         func(m *Msg) { m.Use++ },
	} {
		m := commit
		change(&m)
		if _, err := f.store.Take(f.env(l), &m); err != nil {
			t.Fatal(err)
		}
		if k, _ := f.key(l); k != before {
			t.Fatalf("the follower took up a key on a commit with %s", name)
		}
	}
	f.take(t, l, commit)
	kl, _ := l.key(f)
	if kf, sf := f.key(l); sf != StagePair || kf != kl {
		t.Fatalf("the commit as sent: %v, apart %v", sf, kf != kl)
	}
}
