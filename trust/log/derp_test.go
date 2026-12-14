package log

import (
	"testing"

	"github.com/nning/juist/types"
)

// The public DERP setting is taken; setting it again changes nothing, and a
// checkpoint carries it.
func TestThePublicDERPSetting(t *testing.T) {
	h := newHarness(t, 1, 1)
	tailscale := types.PublicDERP{Tailscale: true}
	h.apply(h.auth.Builder().SetPublicDERP(tailscale))
	if got := h.auth.State().PublicDERP(); got != tailscale {
		t.Fatalf("the state names %+v", got)
	}
	if _, err := h.auth.Builder().SetPublicDERP(tailscale); err == nil {
		t.Error("the setting in effect was set again")
	}
	snap := h.auth.State().Snapshot()
	if snap.PublicDERP == nil || *snap.PublicDERP != tailscale {
		t.Errorf("the snapshot carries %+v", snap.PublicDERP)
	}
	h.apply(h.auth.Builder().SetPublicDERP(types.PublicDERP{}))
	if snap := h.auth.State().Snapshot(); snap.PublicDERP != nil {
		t.Errorf("a setting naming none is written as %+v", snap.PublicDERP)
	}
}
