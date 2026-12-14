package gossip

import (
	"testing"
	"time"

	"github.com/nning/juist/types"
)

// Announcements past a records frame's budget are left for the next round,
// which the peer's hello, naming those it now holds, brings.
func TestAnnouncementsPastTheBudgetFollowInTheNextRound(t *testing.T) {
	priv, err := types.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ep := largestEndpoint(t, priv, types.SchemaMLDSA87)
	ep.Seq = uint64(time.Now().Unix())
	count := maxEndpointBytesPerFrame/endpointBytes(&ep) + 3
	cache := NewCache()
	for i := range count {
		e := *ep.Clone()
		e.Identity = types.Identity{byte(i), byte(i >> 8), 1}
		if !cache.Add(e) {
			t.Fatalf("announcement %d was not held", i)
		}
	}
	n := &Node{opts: Options{Endpoints: cache}}

	var first frame
	n.newerThanSeen(&first, &frame{})
	size := 0
	for i := range first.Endpoints {
		size += endpointBytes(&first.Endpoints[i])
	}
	if len(first.Endpoints) == 0 || len(first.Endpoints) >= count || size > maxEndpointBytesPerFrame {
		t.Fatalf("the first round sent %d of %d announcements, %d bytes of %d", len(first.Endpoints), count, size,
			maxEndpointBytesPerFrame)
	}

	hello := frame{}
	for _, e := range first.Endpoints {
		hello.Seen = append(hello.Seen, Seen{ID: e.Identity, Seq: e.Seq})
	}
	var second frame
	n.newerThanSeen(&second, &hello)
	if len(first.Endpoints)+len(second.Endpoints) != count {
		t.Fatalf("two rounds sent %d and %d of %d announcements", len(first.Endpoints), len(second.Endpoints), count)
	}
}
