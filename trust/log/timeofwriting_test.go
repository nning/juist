package log

import (
	"reflect"
	"testing"

	"github.com/nning/juist/types"
)

// addWritten builds a signed record admitting a new member at the time given.
func (h *harness) addWritten(n types.NodeRecord, written uint64) types.AUM {
	h.t.Helper()
	aum, err := h.auth.Builder().AddNode(n, h.sealer())
	if err != nil {
		h.t.Fatal(err)
	}
	aum.Written = written
	h.signQuorum(&aum)
	return aum
}

func TestTheTimeOfWritingChangesNoState(t *testing.T) {
	h := newHarness(t, 1, 1)
	unsigned, err := h.auth.Builder().AddNode(h.newNode("laptop"), h.sealer())
	if err != nil {
		t.Fatal(err)
	}
	var snaps []*types.Snapshot
	for _, written := range []uint64{1, 4102444800} {
		aum := *unsigned.Clone()
		aum.Written = written
		h.signQuorum(&aum)
		auth := h.fork()
		if err := auth.Inform(aum); err != nil {
			t.Fatalf("a record written at %d was refused: %v", written, err)
		}
		snaps = append(snaps, auth.State().Snapshot())
	}
	if !reflect.DeepEqual(snaps[0], snaps[1]) {
		t.Fatal("two records differing only in their time of writing resolve to different states")
	}
}

func TestATimeOfWritingNeedsSchema28(t *testing.T) {
	h, _ := cutOverHarness(t, 1)
	n := h.newNode("laptop")
	if err := h.auth.Inform(h.addWritten(n, 1)); err == nil {
		t.Fatal("a record at schema 27 carrying a time was taken, which builds of 27 cannot decode")
	}
	if err := h.auth.Inform(h.addWritten(n, 0)); err != nil {
		t.Fatalf("the same record without a time was refused: %v", err)
	}
}

// A genesis, and a checkpoint taken as the anchor, are held to schema 28 for a
// time as every other record is; a disable record, unsigned, carries none.
func TestEveryWayInRefusesATimeBelowSchema28(t *testing.T) {
	h, _ := cutOverHarness(t, 1)
	genesis, err := h.storage.AUM(h.auth.State().GenesisHash())
	if err != nil {
		t.Fatal(err)
	}
	genesis.Written, genesis.Signatures = 1, nil
	h.signQuorum(&genesis)
	if _, err := Create(NewMemStorage(), genesis); err == nil {
		t.Error("a genesis at schema 27 carrying a time was taken")
	}
	cp, err := h.auth.Builder().Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	cp.Written = 1
	h.signQuorum(&cp)
	if _, err := Bootstrap(NewMemStorage(), cp); err == nil {
		t.Error("a checkpoint at schema 27 carrying a time was taken as the anchor")
	}
	off := h.disable(0, h.auth.State())
	off.Written = 1
	if err := h.auth.Inform(off); err == nil {
		t.Error("a disable record carrying a time was taken")
	}
}
