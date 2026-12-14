package enroll

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"filippo.io/edwards25519"

	"github.com/nning/juist/types"
)

// probeWithItsMAC sends the element guess's password alone builds, and the
// confirmation that element's identity K gives: what a guest that knows the
// secret could send. It returns the host's answer and its error.
func probeWithItsMAC(t *testing.T, inv *Invite, guess Secret) (hsFrame, error) {
	t.Helper()
	h, g, closeAll := pipePair()
	defer closeAll()
	done := make(chan error, 1)
	go func() {
		_, err := inv.Accept(h)
		closeAll()
		done <- err
	}()
	w, err := passwordScalar(guess.password())
	if err != nil {
		t.Fatal(err)
	}
	pA := new(edwards25519.Point).ScalarMult(w, spakeM).Bytes()
	if err := writeHandshake(g, &hsFrame{Kind: hsHello, Version: ProtocolVersion, Mode: guess.mode(),
		Nameplate: guess.nameplate(), Element: pA}); err != nil {
		t.Fatal(err)
	}
	reply, err := readHandshake(g)
	if err != nil || reply.Kind != hsReply {
		t.Fatalf("the hello drew %v, %v", reply.Kind, err)
	}
	keys, err := keySchedule(guestIdentity, hostIdentity, pA, reply.Element,
		edwards25519.NewIdentityPoint().Bytes(), scalarBigEndian(w), aadFor(guess.mode()))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeHandshake(g, &hsFrame{Kind: hsConfirm, MAC: keys.confirmGuest}); err != nil {
		t.Fatal(err)
	}
	answer, _ := readHandshake(g)
	closeAll()
	return answer, <-done
}

// The host refuses an element built from the password alone, though the
// confirmation that comes with it is right (enroll.pv: X = identity).
func TestAPasswordElementIsRefusedWithItsOwnConfirmation(t *testing.T) {
	inv := newTestInvite(t)
	answer, err := probeWithItsMAC(t, inv, inv.Code())
	if !errors.Is(err, ErrWrongCode) || answer.Kind != hsRefuse {
		t.Fatalf("the code's element: host %v, answer %v; want the code spent", err, answer.Kind)
	}
	inv = newTestInvite(t)
	answer, err = probeWithItsMAC(t, inv, inv.Link())
	if !errors.Is(err, ErrLinkSpent) || answer.Kind != hsRefuse {
		t.Fatalf("the link's element: host %v, answer %v; want the link spent", err, answer.Kind)
	}
}

// A host that does not know the code, answering with a confirmation of its
// own, is an impostor to the guest (enroll.pv: the guest checks macB).
func TestTheGuestChecksTheHostsConfirmation(t *testing.T) {
	inv := newTestInvite(t)
	h, g, closeAll := pipePair()
	defer closeAll()
	done := make(chan error, 1)
	go func() {
		_, err := Join(g, inv.Code())
		closeAll()
		done <- err
	}()
	hello, err := ReadHello(h)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSpake(false, wrongCode(inv.Code()).password(), aadFor(modeCode))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := s.finish(hello.frame.Element)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeHandshake(h, &hsFrame{Kind: hsReply, Element: s.message()}); err != nil {
		t.Fatal(err)
	}
	if _, err := readHandshake(h); err != nil {
		t.Fatal(err)
	}
	if err := writeHandshake(h, &hsFrame{Kind: hsConfirm, MAC: keys.confirmHost}); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
	case <-time.After(2 * time.Second):
		closeAll()
		err = <-done
	}
	if !errors.Is(err, ErrImpostor) {
		t.Fatalf("the guest took an impostor's confirmation: %v", err)
	}
}

// A guest sends no confirmation for a host's element built from the
// password alone (enroll.pv: Y <> identity).
func TestTheGuestRefusesAPasswordElement(t *testing.T) {
	inv := newTestInvite(t)
	h, g, closeAll := pipePair()
	defer closeAll()
	done := make(chan error, 1)
	go func() {
		_, err := Join(g, inv.Code())
		closeAll()
		done <- err
	}()
	if _, err := ReadHello(h); err != nil {
		t.Fatal(err)
	}
	w, err := passwordScalar(inv.Code().password())
	if err != nil {
		t.Fatal(err)
	}
	element := new(edwards25519.Point).ScalarMult(w, spakeN).Bytes()
	if err := writeHandshake(h, &hsFrame{Kind: hsReply, Element: element}); err != nil {
		t.Fatal(err)
	}
	if f, err := readHandshake(h); err == nil {
		closeAll()
		t.Fatalf("the guest answered a password element with a %v", f.Kind)
	}
	if err := <-done; !errors.Is(err, errPasswordElement) {
		t.Fatalf("the guest: %v", err)
	}
}

// A hello in another protocol version is refused before any element is
// answered (enroll.pvl: the host matches the version).
func TestAHelloInAnotherVersionIsRefused(t *testing.T) {
	inv := newTestInvite(t)
	h, g, closeAll := pipePair()
	defer closeAll()
	go func() {
		_, _ = inv.Accept(h)
		closeAll()
	}()
	s, err := newSpake(true, inv.Code().password(), aadFor(modeCode))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeHandshake(g, &hsFrame{Kind: hsHello, Version: ProtocolVersion + 1, Mode: modeCode,
		Nameplate: inv.Code().nameplate(), Element: s.message()}); err != nil {
		t.Fatal(err)
	}
	if f, err := readHandshake(g); err != nil || f.Kind != hsRefuse || f.Refusal != RefusedVersion {
		t.Fatalf("a hello in version %d drew %v %v, %v", ProtocolVersion+1, f.Kind, f.Refusal, err)
	}
}

// The confirmation keys are bound to the mode, so a secret in one mode
// confirms nothing in the other (enroll.pvl: aadOf(mode)).
func TestTheConfirmationIsBoundToTheMode(t *testing.T) {
	password := newTestInvite(t).Code().password()
	confirm := func(guestMode, hostMode mode) (guest, host []byte) {
		g, err := newSpake(true, password, aadFor(guestMode))
		if err != nil {
			t.Fatal(err)
		}
		h, err := newSpake(false, password, aadFor(hostMode))
		if err != nil {
			t.Fatal(err)
		}
		gk, err := g.finish(h.message())
		if err != nil {
			t.Fatal(err)
		}
		hk, err := h.finish(g.message())
		if err != nil {
			t.Fatal(err)
		}
		return gk.confirmGuest, hk.confirmGuest
	}
	if g, h := confirm(modeCode, modeCode); !bytes.Equal(g, h) {
		t.Fatal("one password in one mode does not confirm")
	}
	if g, h := confirm(modeCode, modeLink); bytes.Equal(g, h) {
		t.Fatal("a confirmation in the code's mode holds in the link's")
	}
}

// A join request proves possession in its own session alone (enroll.pv:
// the proof is over the binding).
func TestAJoinRequestIsBoundToItsSession(t *testing.T) {
	inv := newTestInvite(t)
	h, g := session(t, inv, inv.Code())
	other := newTestInvite(t)
	oh, og := session(t, other, other.Code())
	if h.err != nil || g.err != nil || oh.err != nil || og.err != nil {
		t.Fatalf("sessions: %v, %v, %v, %v", h.err, g.err, oh.err, og.err)
	}
	id, _ := types.GenerateIdentity()
	req, err := NewJoinRequest(g.ch, "phone", id, types.NodeKeys{}, Nonce{1})
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Verify(h.ch); err != nil {
		t.Fatalf("in its own session: %v", err)
	}
	if req.Verify(oh.ch) == nil {
		t.Fatal("a join request from another session verified")
	}
}

// An admission verifies only under the signing key the link names, though
// the admin's Ed25519 key signed it (rebase.pv: the link names the admin).
func TestAnAdmissionHoldsToTheLinksSigningKey(t *testing.T) {
	admin, _ := types.GenerateIdentity()
	other, _ := types.GenerateIdentity()
	guest, _ := types.GenerateIdentity()
	l := newTestInvite(t).Link().WithAdmin(admin.Public(), new(admin.SigningKey87()))
	a := &Admission{Admin: admin.Public(), Network: types.Hash{1}, Head: types.Hash{2}, Guest: guest.Public(),
		Signing: other.SigningKey87()}
	sig, err := admin.Sign(a.message())
	if err != nil {
		t.Fatal(err)
	}
	_, _, pq, err := other.SignMsg(types.CurrentSchema, a.message())
	if err != nil {
		t.Fatal(err)
	}
	a.Sig, a.MLDSA = sig, *pq
	if a.Verify(*l.AdminSigning, nil) == nil {
		t.Fatal("an admission under another ML-DSA key than the link names verified")
	}
}
