package main

import (
	"testing"
	"time"

	"github.com/nning/juist/internal/waiting"
	"github.com/nning/juist/types"
)

// An admin opens a waiting change only where an admin key of this network
// hands it on, signed by both its keys (waiting.pv: the signer is an
// admin): a member device's own key is none.
func TestAWaitingChangeOpensOnlyFromAnAdminKey(t *testing.T) {
	c := newCLI(t)
	c.mustRun("create", "home", "--device", "a", "--admin-name", "alice")
	state := openLog(t, c).State()
	var out syncBuffer
	a := c.app(&out, "")
	h, err := openHome(c.home)
	if err != nil {
		t.Fatal(err)
	}
	a.home = h
	files, err := a.adminKeyFiles()
	if err != nil || len(files) != 1 {
		t.Fatalf("admin keys: %v, %v", files, err)
	}
	alice, device := files[0].priv, nodeKeysOf(t, c).Identity
	if _, admin := state.Admin(device.Public()); admin || state.SigningKey(device.Public()) == nil {
		t.Fatal("the device's key is no member's, or is an admin key")
	}
	auth := openLog(t, c)
	copyBy := func(signer types.PrivateIdentity, network types.Hash, unsigned bool) []byte {
		aum, err := auth.Builder().RenameNetwork("office")
		if err != nil {
			t.Fatal(err)
		}
		if err := aum.Sign(signer); err != nil {
			t.Fatal(err)
		}
		w, err := waiting.Seal(network, types.CurrentSchema, &aum, state.Admins(), state.SigningKey, signer, types.Identity{},
			a.now(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if unsigned {
			w.PQ, w.PQ87 = nil, nil
		}
		b, err := w.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	network := state.GenesisHash()
	for _, tc := range []struct {
		name string
		raw  []byte
		want int
	}{
		{"an admin key's", copyBy(alice, network, false), 1},
		{"a member device's", copyBy(device, network, false), 0},
		{"one without its ML-DSA signature", copyBy(alice, network, true), 0},
		{"another network's", copyBy(alice, types.Hash{9}, false), 0},
	} {
		got, err := a.openWaiting(auth, [][]byte{tc.raw})
		if err != nil || len(got) != tc.want {
			t.Errorf("%s copy: opened %d, %v; want %d", tc.name, len(got), err, tc.want)
		}
	}
}
