//go:build unix

package dht

import (
	"expvar"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A stranger's malformed datagram reaches a library log call juist does not
// configure, so stderr is watched at the descriptor.
func TestAStrangersBadDatagramIsNotLogged(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := newStore(conn, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := unix.Dup(2)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Dup2(int(w.Fd()), 2); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if !restored {
			unix.Dup2(saved, 2)
			unix.Close(saved)
			w.Close()
			restored = true
		}
	}
	defer restore()
	logged := make(chan int, 1)
	go func() {
		n, _ := io.Copy(io.Discard, r)
		logged <- int(n)
	}()

	bad := expvar.Get("dhtReadUnmarshalError").(*expvar.Int)
	before := bad.Value()
	c, err := net.Dial("udp4", conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	datagram := []byte("d1:t" + strings.Repeat("\x01", 60000) + "e")
	const sent = 3
	for range sent {
		if _, err := c.Write(datagram); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for bad.Value() < before+sent && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := bad.Value() - before; got < sent {
		t.Fatalf("the node read %d of %d datagrams", got, sent)
	}
	restore()
	if n := <-logged; n > 0 {
		t.Errorf("%d bad datagrams of %d bytes wrote %d bytes to stderr, want 0", sent, len(datagram), n)
	}
}
