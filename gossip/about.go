package gossip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unicode"

	"github.com/nning/juist/types"
)

// An About is what a member says of the juist it runs: the version Go stamped
// into it and its GOOS/GOARCH. A member may say anything here; nothing acts
// on it.
type About struct {
	Version  string `cbor:"1,keyasint"`
	Platform string `cbor:"2,keyasint"`
}

// maxAboutText bounds each of an [About]'s strings.
const maxAboutText = 128

// ErrNoAbout is a member whose juist does not answer [Node.AskAbout].
var ErrNoAbout = errors.New("its juist does not say what it runs")

func (f *frame) validateAbout() error {
	if f.Network.IsZero() {
		return errors.New("gossip: frame names no network")
	}
	if len(f.Have) > 0 || len(f.Records) > 0 || f.Self != nil || len(f.Endpoints) > 0 || len(f.Leases) > 0 ||
		len(f.Waiting) > 0 || len(f.Keys) > 0 || f.Pair != nil || len(f.Seen) > 0 {
		return errors.New("gossip: an about frame carries nothing of the log")
	}
	if f.About == nil {
		return nil
	}
	for _, s := range []string{f.About.Version, f.About.Platform} {
		if len(s) > maxAboutText {
			return fmt.Errorf("gossip: an about frame says %d bytes of a juist, over the %d limit", len(s), maxAboutText)
		}
		for _, r := range s {
			if r > unicode.MaxASCII || !unicode.IsPrint(r) {
				return errors.New("gossip: an about frame says its juist in more than printable ASCII")
			}
		}
	}
	return nil
}

// AskAbout asks the member peerID at addr what juist it runs. addr is to be
// its overlay address, so that the tunnel says who answers; the frame only
// says a member does.
func (n *Node) AskAbout(ctx context.Context, addr netip.AddrPort, peerID types.Identity) (About, error) {
	view, err := n.opts.Log.View()
	if err != nil {
		return About{}, fmt.Errorf("reading local log state: %w", err)
	}
	dctx, cancel := context.WithTimeout(ctx, n.dialTimeout)
	c, err := n.opts.Dial(dctx, addr)
	cancel()
	if err != nil {
		return About{}, fmt.Errorf("gossip: dialing %v: %w", addr, dialError{err})
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := c.SetDeadline(time.Now().Add(n.timeout)); err != nil {
		return About{}, err
	}
	var ss sessionSeal
	if ss.epoch, err = n.sealEpoch(peerID, view.Epoch); err != nil {
		return About{}, err
	}
	ask := frame{Kind: kindAbout, Network: view.Network, Epoch: view.Epoch, Head: view.Head, Anchor: view.Anchor}
	if err := n.writeSealed(c, &ss, &ask); err != nil {
		return About{}, err
	}
	answer, err := n.readSealed(c, &ss)
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
		return About{}, ErrNoAbout
	}
	if err != nil {
		return About{}, fmt.Errorf("gossip: asking %v what it runs: %w", addr, err)
	}
	if answer.Kind != kindAbout || answer.Network != view.Network || answer.About == nil {
		return About{}, fmt.Errorf("gossip: %v answered what it runs with a %v frame", addr, answer.Kind)
	}
	return *answer.About, nil
}

// answerAbout answers an about frame with this node's [Options.About].
func (n *Node) answerAbout(c net.Conn, ss *sessionSeal, asked *frame, view *View) error {
	if asked.Network != view.Network {
		return errors.New("gossip: asked what juist runs for another network")
	}
	about := n.opts.About
	answer := frame{Kind: kindAbout, Network: view.Network, Epoch: view.Epoch, Head: view.Head, Anchor: view.Anchor, About: &about}
	return n.writeSealed(c, ss, &answer)
}
