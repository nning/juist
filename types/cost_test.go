package types

import (
	"bytes"
	"runtime"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// allocated returns the bytes f allocates.
func allocated(f func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// A record of one-byte array elements that each decode into a 32-byte key is
// refused at a cost bounded by MaxRecordSize, however many arrays it spreads
// them over.
func TestDecodeAUMCostOfCheapElementsIsBounded(t *testing.T) {
	const bound = 16 * MaxRecordSize
	for _, tc := range []struct {
		name   string
		filler any
		rules  int
	}{
		{"nulls", nil, 1024},
		{"empty byte strings", []byte{}, 1024},
		{"nulls within the element limit", nil, 64},
		{"empty byte strings within the element limit", []byte{}, 64},
	} {
		x := make([]any, 1000)
		for i := range x {
			x[i] = tc.filler
		}
		rule := map[int]any{1: map[int]any{2: x, 5: x}, 2: map[int]any{2: x, 5: x}}
		rules := make([]any, tc.rules)
		for i := range rules {
			rules[i] = rule
		}
		b, err := cbor.Marshal(map[int]any{1: int(KindSetPolicy), 2: make([]byte, HashSize), 24: map[int]any{3: rules}})
		if err != nil || len(b) > MaxRecordSize {
			t.Fatalf("%s: building the record: %d bytes, %v", tc.name, len(b), err)
		}
		var derr error
		n := allocated(func() { _, derr = DecodeAUM(b) })
		if derr == nil {
			t.Fatalf("%s: DecodeAUM accepted the record", tc.name)
		}
		if n > bound {
			t.Errorf("%s: refusing %d bytes allocated %d MiB, over %d MiB (%v)", tc.name, len(b), n>>20, bound>>20, derr)
		}
	}
}

func TestCheckElements(t *testing.T) {
	deep := append(bytes.Repeat([]byte{0x81}, maxScanDepth+1), 0)
	const small, oneNull = 4 * bytesPerElement, bytesPerNull
	for _, tc := range []struct {
		name  string
		in    []byte
		limit int
		ok    bool
	}{
		{"null alone", []byte{0xf6}, small, true},
		{"null map value", []byte{0xa1, 0x01, 0xf6}, small, true},
		{"null element", []byte{0x82, 0x00, 0xf6}, small, false},
		{"undefined element", []byte{0x81, 0xf7}, small, false},
		{"null element of an inner array", []byte{0xa1, 0x01, 0x81, 0xf6}, small, false},
		{"tagged null element", []byte{0x81, 0xc0, 0xf6}, small, false},
		{"after an inner array", []byte{0x82, 0x81, 0x00, 0xf6}, small, false},
		{"map after an inner array", []byte{0xa1, 0x81, 0x00, 0xf6}, small, true},
		{"within the null limit", []byte{0x82, 0x00, 0xf6}, oneNull, true},
		{"over the null limit", []byte{0x82, 0xf6, 0xf6}, oneNull, false},
		{"indefinite length", []byte{0x9f, 0xff}, small, false},
		{"truncated, left to the decoder", []byte{0x82, 0x00}, small, true},
		{"too deep", deep, small, false},
		{"within the element limit", append([]byte{0x99, 0x00, 0x04}, make([]byte, 4)...), small, true},
		{"over the element limit", append([]byte{0x99, 0x00, 0x05}, make([]byte, 5)...), small, false},
	} {
		if err := checkElements(tc.in, tc.limit); (err == nil) != tc.ok {
			t.Errorf("%s: % x: %v", tc.name, tc.in, err)
		}
	}
}
