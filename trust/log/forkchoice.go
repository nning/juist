package log

import (
	"fmt"
	"maps"
	"slices"

	"github.com/nning/juist/types"
)

// copiesOf returns the stored records with a's parent and [types.AUM.SigHash],
// in hash order: a's copies, a among them if it is stored.
func copiesOf(r reader, a *types.AUM) ([]types.Hash, error) {
	siblings, err := r.Children(*a.Prev)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(siblings, types.Hash.Compare)
	sh := a.SigHash()
	var out []types.Hash
	for _, s := range siblings {
		sib, err := r.AUM(s)
		if err != nil {
			return nil, fmt.Errorf("log: reading %v: %w", s, err)
		}
		if sib.SigHash() == sh {
			out = append(out, s)
		}
	}
	return out, nil
}

// anchorCopies returns the stored copies of the anchor that verify as it
// does, lowest hash first.
func anchorCopies(r reader, anchor types.Hash, a *types.AUM) ([]types.Hash, error) {
	if a.Prev == nil {
		return []types.Hash{anchor}, nil
	}
	copies, err := copiesOf(r, a)
	if err != nil {
		return nil, err
	}
	out := make([]types.Hash, 0, len(copies))
	for _, h := range copies {
		if h != anchor {
			c, err := r.AUM(h)
			if err != nil {
				return nil, fmt.Errorf("log: reading %v: %w", h, err)
			}
			if verifySelfSigned(&c, a.Kind) != nil {
				continue
			}
		}
		out = append(out, h)
	}
	if !slices.Contains(out, anchor) {
		return nil, fmt.Errorf("log: anchor %v is not stored under its parent", anchor)
	}
	return out, nil
}

// copyGroups gathers hashes, siblings, into copies of one record, each group
// in hash order.
func copyGroups(r reader, hashes []types.Hash) ([][]types.Hash, error) {
	slices.SortFunc(hashes, types.Hash.Compare)
	var out [][]types.Hash
	index := map[types.Hash]int{}
	for _, h := range hashes {
		aum, err := r.AUM(h)
		if err != nil {
			return nil, fmt.Errorf("log: reading %v: %w", h, err)
		}
		sh := aum.SigHash()
		if i, ok := index[sh]; ok {
			out[i] = append(out[i], h)
			continue
		}
		index[sh] = len(out)
		out = append(out, []types.Hash{h})
	}
	return out, nil
}

// pickPrimary applies fork choice to valid siblings of parent, in order:
//  0. a branch holding a [types.KindCutOver] beats every branch that does
//     not, so that members behind follow those past it; one it beats that
//     withdraws authority the winner stands by is not settled;
//  1. a branch loses to a sibling whose branch withdraws the authority a
//     record on it stands by (removes its admin keys, raises the quorum past
//     its votes, or gives a holder fewer votes), so that no authority undoes
//     its own withdrawal; this is weighed against every sibling before the
//     other rules, which rank only the branches it leaves;
//  2. a branch holding a checkpoint with another after it beats one that
//     does not: devices may have compacted past the fork, and refuse the
//     other;
//  3. a revocation beats anything else;
//  4. the lower [types.AUM.SigHash] wins.
//
// Signature weight is deliberately not a rule: it would let one quorum outbid
// another by collecting extras. mutual are the siblings the log cannot settle
// against the winner, which the caller alarms on rather than choosing, each
// with what its branch withdraws: two branches each withdrawing authority the
// other stands by, or every branch undone by another. won is what the
// winner's branch withdraws.
func pickPrimary(r reader, candidates []candidate, parent *State) (_ candidate, mutual map[types.Hash]*branchKeys, won *branchKeys, _ error) {
	// Walking each branch on a chain without forks makes resolution quadratic.
	if len(candidates) == 1 {
		return candidates[0], nil, nil, nil
	}
	keys := make([]branchKeys, len(candidates))
	withdraws := false
	budget := maxOrphanRecords
	for i := range candidates {
		k, err := keysOfBranch(r, candidates[i], parent, false, &budget)
		if err != nil {
			return candidate{}, nil, nil, err
		}
		keys[i] = k
		withdraws = withdraws || k.mayWithdraw
	}
	// Signers need states to tell; only collect them if some branch may
	// withdraw authority.
	if withdraws {
		budget = maxOrphanRecords
		for i := range candidates {
			k, err := keysOfBranch(r, candidates[i], parent, true, &budget)
			if err != nil {
				return candidate{}, nil, nil, err
			}
			keys[i] = k
		}
	}
	// undone reports whether a record of the branch at i stands by authority
	// the branch at j withdraws.
	undone := func(i, j int) bool {
		return keys[j].withdraws() && slices.ContainsFunc(keys[i].signed, func(s signedRecord) bool {
			return s.undoneBy(&keys[j])
		})
	}
	lower := func(c, b *candidate) bool { return c.sigHash.Compare(b.sigHash) < 0 }
	ranks := func(i, j int) bool {
		if keys[i].compacted != keys[j].compacted {
			return keys[i].compacted
		}
		c, b := &candidates[i], &candidates[j]
		rev, bRev := parent.Revokes(&c.aum), parent.Revokes(&b.aum)
		return rev && !bRev || rev == bRev && lower(c, b)
	}
	cutOver := slices.ContainsFunc(keys, func(k branchKeys) bool { return k.cutOver })
	eligible := func(i int) bool { return !cutOver || keys[i].cutOver }
	// Rule 1 rules a branch out wherever it loses so; where it rules out
	// every branch, the rest choose and the caller alarms.
	out, cycle := make([]bool, len(candidates)), true
	for i := range candidates {
		if !eligible(i) {
			continue
		}
		for j := range candidates {
			out[i] = out[i] || j != i && eligible(j) && undone(i, j) && !undone(j, i)
		}
		cycle = cycle && out[i]
	}
	best := -1
	for i := range candidates {
		if eligible(i) && (!out[i] || cycle) && (best < 0 || ranks(i, best)) {
			best = i
		}
	}
	mutual = map[types.Hash]*branchKeys{}
	for i := range candidates {
		if i == best {
			continue
		}
		if eligible(i) && (cycle || undone(i, best) && undone(best, i)) || !eligible(i) && undone(best, i) {
			mutual[candidates[i].hash] = &keys[i]
		}
	}
	return candidates[best], mutual, &keys[best], nil
}

// branchKeys are the authority a branch's records withdraw, and what each of
// them was signed with.
type branchKeys struct {
	removed map[types.Identity]bool

	// quorum is the highest a record on the branch raises it to, zero for
	// none.
	quorum uint32

	// holders are the holder policies records on the branch withdraw votes
	// by, each holder's least.
	holders map[string]types.HolderPolicy

	// mayWithdraw is set where a record might withdraw authority, before
	// states tell.
	mayWithdraw bool

	// compacted is set where the branch holds a checkpoint with another
	// after it.
	compacted bool

	// cutOver is set where the branch holds a [types.KindCutOver].
	cutOver bool

	signed []signedRecord
}

func (k *branchKeys) withdraws() bool {
	return len(k.removed) > 0 || k.quorum > 0 || len(k.holders) > 0
}

// A signedRecord is a record's signatures, any copy's, and the state it
// applies to: nil where any signature counts.
type signedRecord struct {
	aum    *types.AUM
	signed map[types.Identity]bool
	at     *State
}

// undoneBy reports whether the record stands only by authority w withdraws:
// a key it requires that w removes, or votes that, without the keys w
// removes and under the quorum and holder votes w sets, fall short of quorum.
func (s signedRecord) undoneBy(w *branchKeys) bool {
	if s.at == nil {
		return slices.ContainsFunc(slices.Collect(maps.Keys(s.signed)), func(id types.Identity) bool { return w.removed[id] })
	}
	if slices.ContainsFunc(SelfSigners(s.aum), func(id types.Identity) bool { return s.signed[id] && w.removed[id] }) {
		return true
	}
	admins := s.at.Admins()
	for i := range admins {
		if p, ok := w.holders[admins[i].Holder]; ok && admins[i].Holder != "" {
			admins[i].Votes, admins[i].Needed = p.Votes, p.Needed
		}
	}
	return types.CountVotes(admins, func(x types.Identity) bool { return s.signed[x] && !w.removed[x] }) < max(s.at.quorum, w.quorum)
}

// withdrawn notes what a record applied to at withdraws.
func (k *branchKeys) withdrawn(at *State, a *types.AUM) {
	if !at.Revokes(a) {
		return
	}
	switch a.Kind {
	case types.KindSetQuorum:
		k.quorum = max(k.quorum, *a.Quorum)
	case types.KindSetHolder:
		p := *a.Holder
		if q, ok := k.holders[p.Name]; ok {
			p.Votes, p.Needed = min(p.Votes, q.Votes), max(p.Needed, q.Needed)
		}
		if k.holders == nil {
			k.holders = map[string]types.HolderPolicy{}
		}
		k.holders[p.Name] = p
	}
}

// keysOfBranch collects branchKeys (signatures and what states tell only
// withSigners) over every stored record from root on, within budget.
func keysOfBranch(r reader, root candidate, parent *State, withSigners bool, budget *int) (branchKeys, error) {
	k := branchKeys{removed: map[types.Identity]bool{}}
	type group struct {
		copies []types.Hash
		// parent is the state the record applies to, nil below one that
		// does not apply.
		parent *State
		// checkpoints counts those above it on the branch, up to two.
		checkpoints int
	}
	stack := []group{{root.copies, parent, 0}}
	for len(stack) > 0 {
		g := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if *budget -= 1; *budget < -maxChainLength {
			return k, fmt.Errorf("log: branches past %d records; refusing to resolve", maxChainLength)
		}
		var aum types.AUM
		signed := map[types.Identity]bool{}
		var children []types.Hash
		for i, h := range g.copies {
			c, err := r.AUM(h)
			if err != nil {
				return k, fmt.Errorf("log: reading %v: %w", h, err)
			}
			if i == 0 {
				aum = c
			}
			for j := range c.Signatures {
				signed[c.Signatures[j].KeyID] = true
			}
			ch, err := r.Children(h)
			if err != nil {
				return k, err
			}
			children = append(children, ch...)
		}
		if aum.Kind == types.KindDisable {
			continue
		}
		// Nothing below an upgrade past this build is verified, so nothing
		// there counts; the upgrade itself does.
		if aum.Kind == types.KindSchemaUpgrade && *aum.Schema > types.CurrentSchema {
			children = nil
		}
		checkpoints := g.checkpoints
		if aum.Kind == types.KindCheckpoint {
			checkpoints = min(checkpoints+1, 2)
			k.compacted = k.compacted || checkpoints == 2
		}
		k.cutOver = k.cutOver || aum.Kind == types.KindCutOver
		switch aum.Kind {
		case types.KindRemoveAdminKey:
			k.removed[*aum.Subject] = true
			k.mayWithdraw = true
		case types.KindSetQuorum, types.KindSetHolder:
			k.mayWithdraw = true
		}
		var next *State
		switch {
		case !withSigners:
		case g.parent == nil:
			k.signed = append(k.signed, signedRecord{&aum, signed, nil})
		default:
			at := g.parent.at(*aum.Prev)
			k.signed = append(k.signed, signedRecord{&aum, signed, at})
			k.withdrawn(at, &aum)
			if n, err := at.apply(&aum, g.copies[0], applyChain); err == nil {
				next = n
			}
		}
		groups, err := copyGroups(r, children)
		if err != nil {
			return k, err
		}
		for _, c := range groups {
			stack = append(stack, group{c, next, checkpoints})
		}
	}
	return k, nil
}
