package log

import (
	"bytes"
	"slices"

	"github.com/nning/juist/types"
)

// inEffect reports whether what a record does holds in s already, for a
// revocation (revokes, as at its parent) what it withdraws or more. A record
// that lost fork choice is settled once the chain is so past the fork.
func (s *State) inEffect(a *types.AUM, revokes bool) bool {
	if revokes && s.alreadyRevoked(a) {
		return true
	}
	node := func(id types.Identity) *types.NodeRecord { return s.nodes[id] }
	switch a.Kind {
	case types.KindCheckpoint:
		return true
	case types.KindEpochBump:
		return s.epoch >= a.Epoch.Epoch
	case types.KindSchemaUpgrade:
		return s.schema >= *a.Schema
	case types.KindCutOver:
		return s.schema >= types.SchemaMLDSA87
	case types.KindAddNode:
		n := node(a.Node.Identity)
		return n != nil && sameAdmission(n, a.Node)
	case types.KindRemoveNode:
		return node(*a.Subject) == nil
	case types.KindRotateNodeKey:
		n := node(*a.Subject)
		return n != nil && n.WireGuard == a.Keys.WireGuard && n.X25519 == a.Keys.X25519 && n.MLKEM == a.Keys.MLKEM
	case types.KindRotateIdentity:
		n := node(*a.NewIdentity)
		return node(*a.Subject) == nil && n != nil && n.Signing != nil && *n.Signing == *a.NewSigning
	case types.KindSetNodeRoutes:
		n := node(*a.Subject)
		return n != nil && slices.Equal(n.Roles, a.Grant.Roles) && slices.Equal(n.Routes, a.Grant.Routes)
	case types.KindSetNodeNames:
		n := node(*a.Subject)
		return n != nil && slices.Equal(n.Names, a.Names.Names)
	case types.KindSetPublished:
		n := node(*a.Subject)
		return n != nil && slices.Equal(n.Published, a.Publish.Names)
	case types.KindRenameNode:
		n := node(*a.Subject)
		return n != nil && n.Name == *a.NodeName
	case types.KindRenumberNode:
		n := node(*a.Subject)
		return n != nil && n.V4 != nil && *n.V4 == *a.Renumber.V4
	case types.KindAddAdminKey:
		k, ok := s.admins[a.Admin.Public]
		return ok && k.Signing != nil && *k.Signing == *a.Admin.Signing && k.Name == a.Admin.Name &&
			k.Holder == a.Admin.Holder && k.Votes == a.Admin.Votes && k.NeededKeys() == a.Admin.NeededKeys()
	case types.KindRemoveAdminKey:
		_, ok := s.admins[*a.Subject]
		return !ok
	case types.KindSetAdminRecipient:
		k, ok := s.admins[*a.Subject]
		return ok && k.Recipient != nil && k.Recipient.Equal(a.Recipient)
	case types.KindSetHolder:
		held := false
		for _, k := range s.admins {
			if k.Holder == a.Holder.Name {
				if k.Votes != a.Holder.Votes || k.NeededKeys() != max(a.Holder.Needed, 1) {
					return false
				}
				held = true
			}
		}
		return held
	case types.KindSetQuorum:
		return s.quorum == *a.Quorum
	case types.KindSetVouchers:
		return s.Vouchers() == *a.Vouchers
	case types.KindSetDomain:
		return s.domain == *a.Domain
	case types.KindSetPublicDERP:
		return s.publicDERP == *a.PublicDERP
	case types.KindSetPolicy:
		if a.Policy.Empty() {
			return s.policy == nil
		}
		return s.policy != nil && bytes.Equal(s.policy.Encode(), a.Policy.Encode())
	case types.KindRenameNetwork:
		return s.network == *a.Network
	case types.KindRenumberNetwork:
		return s.v4Prefix != nil && *s.v4Prefix == *a.Renumber.Prefix
	case types.KindRetireAddresses:
		return s.v4Retiring == nil && !slices.ContainsFunc(s.Nodes(), func(n types.NodeRecord) bool { return n.Retiring != nil })
	}
	return false
}

// sameAdmission reports whether member n is as admission m names it, but for
// the address and expiry a redone one takes afresh.
func sameAdmission(n, m *types.NodeRecord) bool {
	return n.WireGuard == m.WireGuard && n.X25519 == m.X25519 && n.MLKEM == m.MLKEM &&
		n.Signing != nil && m.Signing != nil && *n.Signing == *m.Signing && n.Name == m.Name &&
		slices.Equal(n.Roles, m.Roles) && slices.Equal(n.Routes, m.Routes) &&
		slices.Equal(n.Names, m.Names) && slices.Equal(n.Published, m.Published)
}
