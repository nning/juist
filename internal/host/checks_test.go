package host

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nning/juist/internal/guest"
	"github.com/nning/juist/internal/keys"
	"github.com/nning/juist/trust/enroll"
	"github.com/nning/juist/types"
)

type countingAdmitter struct{ asked atomic.Int32 }

func (a *countingAdmitter) Admit(context.Context, *enroll.JoinRequest, func(uint32, uint32) error,
	func(enroll.Salt) (enroll.Nonce, error)) (string, *enroll.Admission, error) {
	a.asked.Add(1)
	return "", nil, context.Canceled
}

// A join request whose proof of possession does not verify in this session
// never reaches the admin (enroll.pv: the host verifies the possession).
func TestAJoinRequestThatProvesNothingIsNotAsked(t *testing.T) {
	h, err := Listen(Options{Addrs: func(port uint16) []netip.AddrPort {
		return []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	admin := &countingAdmitter{}
	served := make(chan error, 1)
	go func() {
		served <- h.Serve(ctx, admin, func() ([]types.AUM, [][]byte, [][]byte, error) { return nil, nil, nil, nil }, nil)
	}()
	c, err := net.Dial("tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), h.Port()).String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	ch, err := enroll.Join(c, h.Invite().Link())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := types.GenerateIdentity()
	req, err := enroll.NewJoinRequest(ch, "phone", id, types.NodeKeys{}, enroll.Nonce{1})
	if err != nil {
		t.Fatal(err)
	}
	req.Proof[0] ^= 1
	if err := ch.Send(&enroll.Message{Kind: enroll.KindJoin, Join: req}); err != nil {
		t.Fatal(err)
	}
	if m, err := ch.Receive(); err == nil && m.Kind != enroll.KindRefused {
		t.Fatalf("the host answered a request proving nothing with a %v", m.Kind)
	}
	cancel()
	<-served
	if admin.asked.Load() != 0 {
		t.Fatal("a request proving nothing reached the admin")
	}
}

// A guest adopts no log that admits its identity under other keys than its
// own (enroll.pv: what is admitted is what the guest asked for).
func TestTheGuestAdoptsOnlyALogNamingItsKeys(t *testing.T) {
	admin, _ := types.GenerateIdentity()
	g, err := keys.GenerateNode()
	if err != nil {
		t.Fatal(err)
	}
	other, err := keys.GenerateNode()
	if err != nil {
		t.Fatal(err)
	}
	named := *g
	named.Public.WireGuard = other.Public.WireGuard
	records := network(t, admin, &named)
	h, err := Listen(Options{Addrs: func(port uint16) []netip.AddrPort {
		return []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	served := make(chan error, 1)
	go func() {
		served <- h.Serve(ctx, admitting{func(*enroll.JoinRequest) *enroll.Admission { return nil }},
			func() ([]types.AUM, [][]byte, [][]byte, error) { return records, nil, nil, nil }, nil)
	}()
	stored := false
	_, err = guest.Join(ctx, guest.Options{
		Invite: h.Invite().Link().String(),
		Name:   "phone",
		Keys:   g,
		Adopt:  func([]types.AUM, bool) error { stored = true; return nil },
	})
	if err == nil || stored {
		t.Fatalf("the guest adopted a log naming another WireGuard key: %v", err)
	}
	cancel()
	<-served
}
