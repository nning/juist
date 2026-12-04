package gossip

import (
	"bytes"
	"encoding/binary"
	"net"
	"runtime"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/nning/juist/internal/aead"
)

// A blob read before anything is authenticated holds no more than its size.
func TestABlobHoldsNoMoreThanItsSize(t *testing.T) {
	b, err := readN(bytes.NewReader(make([]byte, maxSealedSize)), maxSealedSize)
	if err != nil || len(b) != maxSealedSize || cap(b) > maxSealedSize+32<<10 {
		t.Errorf("a %d-byte blob: len %d, cap %d, %v", maxSealedSize, len(b), cap(b), err)
	}
}

// A catch-up message announced over its limit is refused by its header, its
// body left unread.
func TestACatchUpMessageOverItsLimitIsRefusedUnread(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	body := make([]byte, aead.EpochLen+maxCatchUpMsg+1)
	written := make(chan int, 1)
	go func() {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
		b.Write(hdr[:])
		n, _ := b.Write(body)
		written <- n
	}()
	if _, err := readCatchUp(a); err == nil {
		t.Fatal("taken")
	}
	a.Close()
	if n := <-written; n != 0 {
		t.Errorf("%d bytes of the body were read", n)
	}
}

// A frame of announcements whose addresses are one-byte elements, each
// decoding into a 32-byte address, is refused at a cost bounded by
// MaxFrameSize.
func TestDecodeFrameCostOfCheapElementsIsBounded(t *testing.T) {
	const bound = 8 * MaxFrameSize
	for _, tc := range []struct {
		name      string
		filler    any
		endpoints int
	}{
		{"nulls", nil, 2000},
		{"empty byte strings", []byte{}, 2000},
		{"nulls within the element limit", nil, 120},
		{"empty byte strings within the element limit", []byte{}, 120},
	} {
		addrs := make([]any, 4096)
		for i := range addrs {
			addrs[i] = tc.filler
		}
		ep := map[int]any{1: make([]byte, 32), 2: make([]byte, 32), 3: addrs, 4: 1, 5: 1}
		eps := make([]any, tc.endpoints)
		for i := range eps {
			eps[i] = ep
		}
		h := make([]byte, 32)
		h[0] = 1
		b, err := cbor.Marshal(map[int]any{1: int(kindRecords), 2: h, 3: 1, 4: h, 8: eps, 9: h})
		if err != nil || len(b) > MaxFrameSize {
			t.Fatalf("%s: building the frame: %d bytes, %v", tc.name, len(b), err)
		}
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, derr := decodeFrame(b)
		runtime.ReadMemStats(&after)
		if derr == nil {
			t.Fatalf("%s: decodeFrame accepted the frame", tc.name)
		}
		if n := after.TotalAlloc - before.TotalAlloc; n > bound {
			t.Errorf("%s: refusing %d bytes allocated %d MiB, over %d MiB (%v)", tc.name, len(b), n>>20, bound>>20, derr)
		}
	}
}
