package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/nning/juist/conn"
	"github.com/nning/juist/internal/names"
	"github.com/nning/juist/internal/policy"
	"github.com/nning/juist/ipc"
	"github.com/nning/juist/trust/log"
	"github.com/nning/juist/types"
)

// effect says what a record would do, one line per change, from the record
// itself and, where a log is held, the state it applies to. It is what an
// admin reads before signing, so it names everything the record changes and
// takes nothing from the file's name or its comments, which whoever handed
// the file over chose.
func effect(aum *types.AUM, state *log.State, now int64) []string {
	d := &describer{state: state, now: now}
	if say, ok := effects[aum.Kind]; ok {
		say(d, aum, state)
	} else {
		d.add("a %s record", aum.Kind)
	}
	return d.out
}

// A describer gathers the lines effect says.
type describer struct {
	state *log.State
	now   int64
	out   []string
}

func (d *describer) add(format string, args ...any) {
	d.out = append(d.out, ipc.Printable(fmt.Sprintf(format, args...)))
}

// member names a member as the state knows it.
func (d *describer) member(id types.Identity) string {
	if d.state != nil {
		if n, ok := d.state.Node(id); ok {
			return fmt.Sprintf("%s (%v)", displayMember(n), id.ShortString())
		}
	}
	return id.ShortString()
}

// effects says each kind of record; TestEveryKindIsDescribed holds every kind
// to one.
var effects = map[types.Kind]func(d *describer, aum *types.AUM, state *log.State){
	types.KindGenesis:           effectSnapshot,
	types.KindCheckpoint:        effectSnapshot,
	types.KindAddNode:           effectAddNode,
	types.KindRemoveNode:        effectRemoveNode,
	types.KindSetNodeRoutes:     effectSetNodeRoutes,
	types.KindRotateNodeKey:     effectRotateNodeKey,
	types.KindRotateIdentity:    effectRotateIdentity,
	types.KindAddAdminKey:       effectAddAdminKey,
	types.KindSetHolder:         effectSetHolder,
	types.KindRemoveAdminKey:    effectRemoveAdminKey,
	types.KindSetAdminRecipient: effectSetAdminRecipient,
	types.KindSetQuorum:         effectSetQuorum,
	types.KindEpochBump:         effectEpochBump,
	types.KindSchemaUpgrade:     effectSchemaUpgrade,
	types.KindSetVouchers:       effectSetVouchers,
	types.KindRenumberNetwork:   effectRenumberNetwork,
	types.KindRenumberNode:      effectRenumberNode,
	types.KindRetireAddresses:   effectRetireAddresses,
	types.KindSetNodeNames:      effectSetNodeNames,
	types.KindSetDomain:         effectSetDomain,
	types.KindSetPublished:      effectSetPublished,
	types.KindRenameNetwork:     effectRenameNetwork,
	types.KindSetPolicy:         effectSetPolicy,
	types.KindSetPublicDERP:     effectSetPublicDERP,
	types.KindCutOver:           effectCutOver,
	types.KindRenameNode:        effectRenameNode,
	types.KindDisable:           effectDisable,
}

func effectSnapshot(d *describer, aum *types.AUM, state *log.State) {
	st := aum.State
	if aum.Kind == types.KindGenesis {
		d.add("creates the network %q at %v", st.Network, st.Schema)
	} else {
		d.add("checkpoints %q at %v", st.Network, st.Schema)
	}
	d.add("a change needs %s", count(st.Quorum, "vote"))
	if st.Vouchers > 1 {
		d.add("requires %d vouchers", st.Vouchers)
	}
	for _, p := range adminPeople(st.Admins) {
		ids := make([]string, len(p.keys))
		for i, k := range p.keys {
			ids[i] = k.Public.ShortString()
			if on := keyMachine(k); on != "" {
				ids[i] += " on " + on
			}
		}
		signs := "key " + ids[0]
		if len(p.keys) > 1 {
			signs = fmt.Sprintf("%d of %d keys (%s)", p.keys[0].NeededKeys(), len(p.keys), strings.Join(ids, ", "))
		}
		d.add("admin %s: %s, %s", p.name, count(p.keys[0].Votes, "vote"), signs)
	}
	for _, n := range st.Nodes {
		d.add("device %s (%v)%s", displayMember(n), n.Identity.ShortString(), rolesSuffix(n.Roles))
	}
	if st.Policy != nil {
		d.add("access policy with %s", count(len(st.Policy.Rules), "rule"))
	}
}

func effectAddNode(d *describer, aum *types.AUM, state *log.State) {
	n := aum.Node
	d.add("admits the device %q (%v)", n.Name, n.Identity.ShortString())
	keys := keysDigest(types.NodeKeys{WireGuard: n.WireGuard, X25519: n.X25519, MLKEM: n.MLKEM})
	if n.Signing != nil {
		sum := sha256.Sum256(n.Signing.Bytes())
		keys += ", signing " + hex.EncodeToString(sum[:6])
	}
	d.add("with the keys %s", keys)
	if n.Expiry != 0 {
		d.add("expiring %s", deadline(n.Expiry))
	}
	if n.V4 != nil {
		d.add("at %v", *n.V4)
	}
	d.add("with %s", rolesPhrase(n.Roles))
	if len(n.Routes) > 0 {
		d.add("routing %v", n.Routes)
	}
	for _, name := range n.Names {
		d.add("pointing %s at it", name)
	}
	domain := "DOMAIN"
	if state != nil {
		domain = cmp.Or(state.Domain(), domain)
	}
	for _, p := range n.Published {
		d.add("%s", publishedLine("publishing", p, domain, "it"))
	}
}

func effectRemoveNode(d *describer, aum *types.AUM, state *log.State) {
	roles := ""
	if state != nil {
		if n, ok := state.Node(*aum.Subject); ok {
			roles = rolesSuffix(n.Roles)
		}
	}
	d.add("removes the device %s%s", d.member(*aum.Subject), roles)
}

func effectSetNodeRoutes(d *describer, aum *types.AUM, state *log.State) {
	var cur *types.NodeRecord
	if state != nil {
		if n, ok := state.Node(*aum.Subject); ok {
			cur = &n
		}
	}
	// Said as what changes, where the log says what it has cur.
	if cur == nil {
		d.add("gives %s %s", d.member(*aum.Subject), rolesPhrase(aum.Grant.Roles))
	} else {
		var added, taken []types.Role
		for _, r := range aum.Grant.Roles {
			if !slices.Contains(cur.Roles, r) {
				added = append(added, r)
			}
		}
		for _, r := range cur.Roles {
			if !slices.Contains(aum.Grant.Roles, r) {
				taken = append(taken, r)
			}
		}
		if len(added) > 0 {
			d.add("gives %s the %s %s", d.member(*aum.Subject), plural(len(added), "role"), describeRoles(added))
		}
		if len(taken) > 0 {
			d.add("takes the %s %s from %s", plural(len(taken), "role"), describeRoles(taken), d.member(*aum.Subject))
		}
		if len(added)+len(taken) == 0 && slices.Equal(cur.Routes, aum.Grant.Routes) {
			d.add("leaves %s as it is, with %s", d.member(*aum.Subject), rolesPhrase(cur.Roles))
		}
	}
	// Routes are shown whenever they change, taking them away too.
	switch {
	case cur != nil && !slices.Equal(cur.Routes, aum.Grant.Routes):
		d.add("changes its routes from %s to %s", describeRoutes(cur.Routes),
			describeRoutes(aum.Grant.Routes))
	case cur == nil && len(aum.Grant.Routes) > 0:
		d.add("routing %v", aum.Grant.Routes)
	}
	for _, r := range aum.Grant.Routes {
		if r.Bits() > 0 && (cur == nil || !slices.Contains(cur.Routes, r)) &&
			slices.ContainsFunc(conn.Internet(true, true, nil), r.Overlaps) {
			d.add("%v is public space: every member reaches it through %s", r, d.member(*aum.Subject))
		}
	}
	if state == nil {
		return
	}
	if old, ok := state.V4Retiring(); ok {
		for _, p := range old.Prefixes {
			if slices.ContainsFunc(aum.Grant.Routes, func(r netip.Prefix) bool { return r.Bits() > 0 && r.Overlaps(p) }) {
				d.takes(p.String()+", the old range", old.Until)
			}
		}
	}
}

// takes says that a change takes what, an old address or range, from its
// retirement, and when that would have ended.
func (d *describer) takes(what string, until uint64) {
	if (&types.RetiringV4{Until: until}).Live(d.now) {
		d.add("takes %s, in use until %s: devices not told yet lose it now", what, deadline(until))
		return
	}
	d.add("takes %s", what)
}

func effectRotateNodeKey(d *describer, aum *types.AUM, state *log.State) {
	d.add("replaces the keys of %s with %s", d.member(*aum.Subject), keysDigest(*aum.Keys))
}

func effectRotateIdentity(d *describer, aum *types.AUM, state *log.State) {
	d.add("replaces the identity key of %s with %v", d.member(*aum.Subject), aum.NewIdentity.ShortString())
	if state != nil {
		if n, ok := state.Node(*aum.Subject); ok {
			d.add("which takes over %s", rolesPhrase(n.Roles))
		}
	}
}

func effectAddAdminKey(d *describer, aum *types.AUM, state *log.State) {
	k := aum.Admin
	if k.Holder == "" {
		d.add("gives the admin key %s (%v) %s", orDash(k.Name), k.Public.ShortString(), count(k.Votes, "vote"))
	} else {
		key := k.Public.ShortString()
		if on := keyMachine(*k); on != "" {
			key += " on " + on
		}
		d.add("gives %s the admin key %s, casting %s", k.Holder, key, count(k.Votes, "vote"))
		if state != nil {
			if n := len(holderKeys(state, k.Holder)); n > 0 {
				d.add("%s holds %s already; together they vote once", k.Holder, count(n, "key"))
			}
		}
	}
	if state != nil {
		after := append(state.Admins(), *k)
		d.add("(quorum %d of %d; %d after)", state.Quorum(), state.TotalVotes(), types.AchievableVotes(after))
	}
}

func effectSetHolder(d *describer, aum *types.AUM, state *log.State) {
	h := aum.Holder
	d.add("counts the %s of %s only when %d of their keys sign", count(h.Votes, "vote"), h.Name, h.Needed)
	if state != nil {
		if keys := holderKeys(state, h.Name); len(keys) > 0 {
			d.add("(holds %s, needs %d now)", count(len(keys), "key"), keys[0].NeededKeys())
		}
	}
}

func effectRemoveAdminKey(d *describer, aum *types.AUM, state *log.State) {
	name := aum.Subject.ShortString()
	if state != nil {
		if k, ok := state.Admin(*aum.Subject); ok {
			on := ""
			if m := keyMachine(k); m != "" {
				on = " on " + m
			}
			name = fmt.Sprintf("%s (%s, %s)", k.Public.ShortString()+on, orDash(keyPerson(k)), count(k.Votes, "vote"))
		}
	}
	d.add("takes the vote away from the admin key %s", name)
}

func effectSetAdminRecipient(d *describer, aum *types.AUM, state *log.State) {
	name := "the admin key " + aum.Subject.ShortString()
	if state != nil {
		if k, ok := state.Admin(*aum.Subject); ok {
			if m := keyMachine(k); m != "" {
				name += " on " + m
			}
			if p := keyPerson(k); p != "" {
				name += " (" + p + ")"
			}
		}
	}
	d.add("gives %s the encryption key %s", name, recipientDigest(*aum.Recipient))
}

func effectSetQuorum(d *describer, aum *types.AUM, state *log.State) {
	if state != nil {
		d.add("changes the quorum from %d to %d, of %d", state.Quorum(), *aum.Quorum, state.TotalVotes())
	} else {
		d.add("sets the quorum to %d", *aum.Quorum)
	}
}

func effectEpochBump(d *describer, aum *types.AUM, state *log.State) {
	d.add("rotates the group secret")
}

func effectSchemaUpgrade(d *describer, aum *types.AUM, state *log.State) {
	d.add("raises the record schema to %d; devices on older builds stop until updated", *aum.Schema)
}

func effectCutOver(d *describer, aum *types.AUM, state *log.State) {
	d.add("moves %s and every admin key to ML-DSA-87 and ML-KEM-1024", count(len(aum.CutOver.Members), "device"))
}

func effectSetVouchers(d *describer, aum *types.AUM, state *log.State) {
	if state != nil {
		d.add("requires %d vouchers, not %d", *aum.Vouchers, max(state.Vouchers(), 1))
	} else {
		d.add("requires %d vouchers", *aum.Vouchers)
	}
}

func effectRenumberNetwork(d *describer, aum *types.AUM, state *log.State) {
	r := aum.Renumber
	if state != nil {
		d.add("moves every device from %v to %v", state.V4Range(), *r.Prefix)
	} else {
		d.add("moves every device to %v", *r.Prefix)
	}
	for _, e := range r.Addrs {
		d.add("%s to %v", d.member(e.Identity), e.V4)
	}
	d.add("old addresses until %s", deadline(r.Until))
	if past := deadlineNote(r.Until, d.now); past != "" {
		d.add("%s", past)
	}
}

func effectRenumberNode(d *describer, aum *types.AUM, state *log.State) {
	r := aum.Renumber
	var old *netip.Addr
	known := false
	if state != nil {
		if n, ok := state.Node(*aum.Subject); ok {
			old, known = n.V4, true
		}
	}
	atOnce := r.Until == types.RetireAtOnce && (old != nil || !known)
	if atOnce {
		d.add("moves %s to %v at once", d.member(*aum.Subject), *r.V4)
	} else {
		d.add("moves %s to %v", d.member(*aum.Subject), *r.V4)
	}
	switch {
	case atOnce && old != nil:
		d.add("retires %v now: devices not told yet reach the device over IPv6 only", *old)
	case atOnce:
		d.add("retires its old address now")
	case r.Until == types.RetireAtOnce:
	case old != nil:
		d.add("%v until %s", *old, deadline(r.Until))
		if past := deadlineNote(r.Until, d.now); past != "" {
			d.add("%s", past)
		}
	}
	if state == nil {
		return
	}
	for _, n := range state.Nodes() {
		if n.Identity != *aum.Subject && n.Retiring != nil && n.Retiring.Addr == *r.V4 {
			d.takes(fmt.Sprintf("%v, %s's old address", *r.V4, d.member(n.Identity)), n.Retiring.Until)
		}
	}
}

func effectRetireAddresses(d *describer, aum *types.AUM, state *log.State) {
	d.add("retires old addresses before their deadlines")
}

func effectSetNodeNames(d *describer, aum *types.AUM, state *log.State) {
	var had []string
	if state != nil {
		if n, ok := state.Node(*aum.Subject); ok {
			had = n.Names
		}
	}
	// What each member that accepts names then resolves, which is what
	// an approver has to weigh: a public name sent into the network.
	for _, n := range aum.Names.Names {
		if !slices.Contains(had, n) {
			d.add("points %s at %s", n, d.member(*aum.Subject))
		}
	}
	for _, n := range had {
		if !slices.Contains(aum.Names.Names, n) {
			d.add("no longer points %s at %s", n, d.member(*aum.Subject))
		}
	}
	if len(d.out) == 0 {
		d.add("leaves the names of %s as they are", d.member(*aum.Subject))
	}
}

func effectSetPublicDERP(d *describer, aum *types.AUM, _ *log.State) {
	if aum.PublicDERP.Tailscale {
		d.add("uses Tailscale's public DERP servers where no member relays")
		return
	}
	d.add("uses no public DERP servers")
}

func effectSetDomain(d *describer, aum *types.AUM, state *log.State) {
	was := ""
	if state != nil {
		was = state.Domain()
	}
	switch dom := *aum.Domain; {
	case dom == "" && was != "":
		d.add("withdraws the public domain %s", was)
	case dom == "":
		d.add("withdraws the public domain")
	case was != "":
		d.add("moves the public domain from %s to %s, and every published name with it", was, dom)
		d.add(domainResolution, dom)
		for _, n := range state.Nodes() {
			if slices.ContainsFunc(n.Published, func(p types.PublishedName) bool { return p.Label == "" }) {
				d.add("publishes the domain %s itself on %s", dom, displayMember(n))
			}
		}
	default:
		d.add("sets the public domain to %s", dom)
		d.add(domainResolution, dom)
	}
}

func effectSetPublished(d *describer, aum *types.AUM, state *log.State) {
	var had []types.PublishedName
	domain := "DOMAIN"
	if state != nil {
		if n, ok := state.Node(*aum.Subject); ok {
			had = n.Published
		}
		domain = cmp.Or(state.Domain(), domain)
	}
	// What the internet then reaches, which is what an approver weighs.
	for _, p := range aum.Publish.Names {
		if !slices.Contains(had, p) {
			d.add("%s", publishedLine("publishes", p, domain, d.member(*aum.Subject)))
			if types.OwnName(p.Label) && ipc.ReachedDirectly(p) && !slices.ContainsFunc(had, func(q types.PublishedName) bool { return q.Label == p.Label }) {
				d.add("so every member resolves %s to %s, outside the network domain", p.Label, d.member(*aum.Subject))
			}
			if state != nil && p.Public == 0 && namedByRules(state.Policy(), p.Label) {
				d.add("so access policy rules to %s open port %d of %s to their sources",
					publishedPhrase(p, domain), p.Port, d.member(*aum.Subject))
			}
		}
		if i := slices.IndexFunc(had, func(q types.PublishedName) bool { return q.Label == p.Label }); i >= 0 &&
			had[i].Members && !p.Members {
			d.add("makes %s public on the internet: it was for members only", publishedPhrase(p, domain))
		}
	}
	for _, p := range had {
		if !slices.ContainsFunc(aum.Publish.Names, func(q types.PublishedName) bool { return q.Label == p.Label }) {
			d.add("no longer publishes %s", publishedPhrase(p, domain))
		}
	}
	if len(d.out) == 0 {
		d.add("leaves what %s publishes as it is", d.member(*aum.Subject))
	}
}

func effectRenameNetwork(d *describer, aum *types.AUM, state *log.State) {
	if state != nil {
		d.add("renames the network %q to %q", state.Network(), *aum.Network)
	} else {
		d.add("renames the network to %q", *aum.Network)
	}
}

func effectSetPolicy(d *describer, aum *types.AUM, state *log.State) {
	d.out = append(d.out, policyEffect(aum.Policy, state, d.now)...)
}

func effectRenameNode(d *describer, aum *types.AUM, state *log.State) {
	d.add("renames %s to %q", d.member(*aum.Subject), *aum.NodeName)
	if state == nil {
		return
	}
	n, ok := state.Node(*aum.Subject)
	if !ok {
		return
	}
	// What others then reach it by, which is what an approver weighs.
	if network := names.Label(state.Network()); network != "" {
		zone := network + "." + types.NamesTLD
		was, is := names.Label(n.Name), names.Label(*aum.NodeName)
		// A label two members held, which resolved to neither, goes to the other.
		var other string
		for _, o := range state.Nodes() {
			if o.Identity != n.Identity && was != "" && names.Label(o.Name) == was {
				other = d.member(o.Identity)
			}
		}
		switch {
		case was == is:
		case other != "" && is != "":
			d.add("%s.%s resolves to it, and %s.%s to %s", is, zone, was, zone, other)
		case other != "":
			d.add("%s.%s resolves to %s", was, zone, other)
		case was != "" && is != "":
			d.add("%s.%s resolves to it, and %s.%s no longer does", is, zone, was, zone)
		case was != "":
			d.add("%s.%s no longer resolves, and no name under %s does", was, zone, zone)
		case is != "":
			d.add("%s.%s resolves to it", is, zone)
		}
	}
	renamed := n.Clone()
	renamed.Name = *aum.NodeName
	was, _ := n.ShareLabel()
	is, _ := renamed.ShareLabel()
	if n.HasRole(types.RolePublish) && state.Domain() != "" && was != is {
		d.add("shares under %s, not %s", nameUnder(is, state.Domain()), nameUnder(was, state.Domain()))
	}
}

func effectDisable(d *describer, aum *types.AUM, state *log.State) {
	d.add("ends the network for good with a break-glass secret: every device stops")
}

// deadlineNote warns of a renumbering whose deadline has passed, or is near.
// Its deadline was fixed when it was proposed, so every approval after that
// leaves less of the transition: applied past it, it moves every address at
// once, with nothing to fall back on; applied close to it, a device offline
// for longer than is left loses its old address before it hears of the new.
func deadlineNote(until uint64, now int64) string {
	left := time.Duration(int64(min(until, 1<<32))-now) * time.Second
	switch {
	case left <= 0:
		return "BUT that deadline has passed: old addresses stop when it applies; redo it with a longer --for"
	case left < shortTransition:
		return fmt.Sprintf("BUT only %s of that is left: a device offline longer loses its old address "+
			"before it learns the new one; if too short, redo it with a longer --for", roughly(left))
	}
	return ""
}

// shortTransition is how little of a renumbering's transition is worth an
// approver's attention: less than the freshness TTL a device may be offline
// for and still count as current.
const shortTransition = 48 * time.Hour

// changesAuthority reports whether a record changes who may approve changes
// or vouch for the network's state. Such a record is approved only where the
// log it applies to is held: without one, juist cannot show what it changes,
// only what it claims. An identity rotation moves a member's roles — an admin
// device's too — to the new key, which only the log can say.
func changesAuthority(aum *types.AUM) bool {
	if aum.Kind == types.KindAddNode {
		return slices.Contains(aum.Node.Roles, types.RoleAdmin)
	}
	changes, known := kindChangesAuthority[aum.Kind]
	return changes || !known
}

// kindChangesAuthority is, for every kind but an admission, whether its record
// can; a kind missing from it is taken to.
var kindChangesAuthority = map[types.Kind]bool{
	types.KindGenesis:           true,
	types.KindRemoveNode:        true, // the device may be a voucher, which only the log says
	types.KindSetNodeRoutes:     true, // it can grant the admin role, or take the last one away
	types.KindRotateNodeKey:     false,
	types.KindRotateIdentity:    true,
	types.KindAddAdminKey:       true,
	types.KindRemoveAdminKey:    true,
	types.KindSetQuorum:         true,
	types.KindCheckpoint:        true,
	types.KindEpochBump:         false,
	types.KindSchemaUpgrade:     true,
	types.KindSetVouchers:       true,
	types.KindSetHolder:         true,
	types.KindRenumberNetwork:   false,
	types.KindRenumberNode:      false,
	types.KindRetireAddresses:   false,
	types.KindRenameNetwork:     false,
	types.KindSetAdminRecipient: true,
	types.KindSetNodeNames:      false,
	types.KindSetDomain:         false,
	types.KindSetPublished:      false,
	types.KindRenameNode:        false,
	types.KindDisable:           true,
	types.KindSetPolicy:         false,
	types.KindSetPublicDERP:     false,
	types.KindCutOver:           true,
}

// policyEffect is the policy p as a diff against the one in state, with the
// tests it fails.
func policyEffect(p *types.Policy, state *log.State, now int64) []string {
	name := func(types.Identity) string { return "" }
	var was string
	if state != nil {
		name = policy.Names(state)
		if cur := state.Policy(); cur != nil {
			was = policy.Format(cur, name)
		}
	}
	if p.Empty() {
		return []string{"withdraws the access policy: every device may open anything on every other"}
	}
	out := []string{"replaces the access policy:"}
	if state == nil || state.Policy() == nil {
		out = []string{"sets an access policy: devices open on each other only what it passes"}
	}
	out = append(out, policy.Diff(was, policy.Format(p, name))...)
	if state != nil {
		n := policy.NetworkOf(state, now)
		n.Policy = p
		for _, f := range n.Failures(name) {
			out = append(out, "fails its own "+f.Text)
		}
	}
	return out
}

// voucherLost returns the device aum takes the admin role from, by removing
// it or by a grant without the role.
func voucherLost(state *log.State, aum *types.AUM) (types.NodeRecord, bool) {
	switch {
	case aum.Kind == types.KindRemoveNode:
	case aum.Kind == types.KindSetNodeRoutes && !slices.Contains(aum.Grant.Roles, types.RoleAdmin):
	default:
		return types.NodeRecord{}, false
	}
	n, ok := state.Node(*aum.Subject)
	return n, ok && slices.Contains(n.Roles, types.RoleAdmin)
}

// plural is word, or its plural where n is not one.
func plural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// rolesPhrase is "no role", or "the roles: relay, admin".
func rolesPhrase(roles []types.Role) string {
	if len(roles) == 0 {
		return "no role"
	}
	return "the roles: " + describeRoles(roles)
}

func rolesSuffix(roles []types.Role) string {
	if len(roles) == 0 {
		return ""
	}
	return ", " + describeRoles(roles)
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func describeRoutes(r []netip.Prefix) string {
	if len(r) == 0 {
		return "none"
	}
	return fmt.Sprint(r)
}

// keysDigest names a device's data-plane and sealing keys in a short, stable
// form, which "juist rotate" prints on the device for an approver to
// compare.
func keysDigest(k types.NodeKeys) string {
	sum := sha256.Sum256(slices.Concat(k.WireGuard[:], k.X25519[:], k.MLKEM[:]))
	return hex.EncodeToString(sum[:6])
}

// recipientDigest names an encryption key in the same form.
func recipientDigest(r types.RecipientKey) string {
	sum := sha256.Sum256(slices.Concat(r.X25519[:], r.MLKEM[:]))
	return hex.EncodeToString(sum[:6])
}

// publishedLine says what publishing p on the device called it opens to the
// internet, which is what an approver weighs: a port of every ingress where
// p is published by TCP.
func publishedLine(verb string, p types.PublishedName, domain, it string) string {
	line := fmt.Sprintf("%s %s on port %d of %s", verb, publishedPhrase(p, domain), p.Port, it)
	if p.Public != 0 {
		line = fmt.Sprintf("%s %s by TCP on port %d of every ingress, to port %d of %s", verb,
			publishedPhrase(p, domain), p.Public, p.Port, it)
	}
	if p.Proxy {
		line += ", with PROXY protocol"
	}
	if p.Members {
		line += ", for members only"
	}
	return line
}

// namedByRules reports whether a rule of p names the published name label.
func namedByRules(p *types.Policy, label string) bool {
	return p != nil && slices.ContainsFunc(p.Rules, func(r types.PolicyRule) bool { return slices.Contains(r.To.Names, label) })
}

// publishedPhrase is p's name under domain as an approval says it, the
// domain itself said so.
func publishedPhrase(p types.PublishedName, domain string) string {
	if p.Label == "" {
		return "the domain " + domain + " itself"
	}
	return p.Under(domain)
}

// domainResolution is what a public domain makes of members' resolution,
// which an approver weighs: every name of it goes to juistd, without each
// device's consent, and DNSSEC with it.
const domainResolution = "has every member resolve %s through juistd, with DNSSEC off for it"
