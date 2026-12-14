package gossip

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nning/juist/internal/keyring"
	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

func TestAMemberSaysWhatJuistItRuns(t *testing.T) {
	network := types.Hash{1}
	s, err := secrets.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	want := About{Version: "v0.38.0", Platform: "linux/arm64"}
	a := newTestNodeTimeout(t, network, 3, s, 2*time.Second, func(o *Options) { o.About = want })
	b := newTestNode(t, network, 3, s)
	got, err := b.node.AskAbout(t.Context(), a.addr(), a.id)
	if err != nil || got != want {
		t.Fatalf("asked, a says %+v, %v; want %+v", got, err, want)
	}
	// The question leaves log sync as it was.
	if err := b.node.SyncWith(t.Context(), a.addr(), types.Identity{}); err != nil {
		t.Fatalf("sync after the question: %v", err)
	}
}

// A build before the about frame reads it as a frame of a kind it does not
// know and closes the connection, answering nothing.
func TestABuildThatDoesNotSayWhatItRunsIsNoAbout(t *testing.T) {
	network := types.Hash{1}
	s, err := secrets.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	read := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			read <- err
			return
		}
		defer c.Close()
		blob, err := readBlob(c)
		if err == nil {
			kr := keyring.New()
			kr.Adopt(3, s)
			_, _, err = open(kr, blob)
		}
		read <- err
	}()
	b := newTestNode(t, network, 3, s)
	tn := &testNode{port: uint16(ln.Addr().(*net.TCPAddr).Port)}
	tn.real = ln.Addr().(*net.TCPAddr).AddrPort()
	if _, err := b.node.AskAbout(t.Context(), tn.addr(), types.Identity{}); !errors.Is(err, ErrNoAbout) {
		t.Fatalf("an older build reads as %v, want ErrNoAbout", err)
	}
	if err := <-read; err != nil {
		t.Fatalf("the question did not reach the older build sealed: %v", err)
	}
}

func TestAnAboutFrameCarriesNothingElse(t *testing.T) {
	base := func() frame {
		return frame{Kind: kindAbout, Network: types.Hash{1}, Anchor: types.Hash{2}, About: &About{Version: "v1", Platform: "linux/amd64"}}
	}
	if f := base(); f.validate() != nil {
		t.Fatalf("a plain about frame is refused: %v", f.validate())
	}
	for name, change := range map[string]func(*frame){
		"records":       func(f *frame) { f.Records = [][]byte{{1}} },
		"announcement":  func(f *frame) { f.Self = &Endpoint{} },
		"long version":  func(f *frame) { f.About.Version = strings.Repeat("v", maxAboutText+1) },
		"control bytes": func(f *frame) { f.About.Platform = "linux\x1b[31m" },
		"no network":    func(f *frame) { f.Network = types.Hash{} },
	} {
		f := base()
		change(&f)
		if f.validate() == nil {
			t.Errorf("an about frame with %s is taken", name)
		}
	}
	hello := frame{Kind: kindHello, Network: types.Hash{1}, Anchor: types.Hash{2}, About: &About{}}
	if hello.validate() == nil {
		t.Error("a hello saying what juist runs is taken")
	}
}

// The question is answered under the epoch's gossip key alone, never inside a
// catch-up, which a member that slept through the epochs is granted.
func TestACatchUpIsNotAskedWhatJuistRuns(t *testing.T) {
	p := newCatchUpPair(t)
	c, err := p.sleeper.node.opts.Dial(t.Context(), p.peer.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	view, err := p.sleeper.node.opts.Log.View()
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := p.sleeper.node.askCatchUp(c, &view)
	if err != nil {
		t.Fatalf("no catch-up granted: %v", err)
	}
	ss := sessionSeal{catchUp: key}
	ask := frame{Kind: kindAbout, Network: view.Network, Epoch: view.Epoch, Head: view.Head, Anchor: view.Anchor}
	if err := p.sleeper.node.writeSealed(c, &ss, &ask); err != nil {
		t.Fatal(err)
	}
	if answer, err := p.sleeper.node.readSealed(c, &ss); err == nil {
		t.Fatalf("a catch-up was answered with a %v frame, saying %+v", answer.Kind, answer.About)
	}
}
