package types

import (
	"strings"
	"testing"
)

// A state names its public DERP servers one way: a setting naming none is
// absent.
func TestASnapshotNamesItsPublicDERPOneWay(t *testing.T) {
	for _, c := range []struct {
		schema SchemaVersion
		derp   *PublicDERP
		ok     bool
	}{
		{MinSchema, &PublicDERP{Tailscale: true}, true},
		{MinSchema, &PublicDERP{}, false},
	} {
		s := Snapshot{Schema: c.schema, PublicDERP: c.derp}
		err := s.StaticValidate(true)
		if refusedForDERP := err != nil && strings.Contains(err.Error(), "public DERP"); refusedForDERP == c.ok {
			t.Errorf("schema %d, %+v: %v", c.schema, c.derp, err)
		}
	}
}
