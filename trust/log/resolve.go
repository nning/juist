package log

import (
	"errors"
	"fmt"
	"slices"

	"github.com/nning/juist/types"
)

// resolution is the outcome of walking the record DAG from an anchor.
type resolution struct {
	chain     []types.Hash
	state     *State
	orphans   []Orphan
	reachable map[types.Hash]bool

	// copies are the copies of the chain's records that have several.
	copies []types.Hash

	// listed is every member the chain named from the anchor on, with its
	// last signing key.
	listed map[types.Identity]types.SigningKey

	// tooNew is set when the walk stopped at an authorized schema upgrade
	// this build cannot implement. The state is the one before it.
	tooNew *SchemaTooNewError

	// unread are the upgrades past this build, on the chain or off it: what
	// hangs from them is never read.
	unread map[types.Hash]bool

	// disabled is the first disable record the walk met, chain first.
	disabled *DisabledError
}

// resolve computes the active chain and the branches off it. It must stay a
// pure function of the records reachable from the anchor (no clock, no
// randomness, no arrival or storage order), so nodes holding the same records
// reach the same state.
func resolve(st reader, anchor types.Hash) (*resolution, error) {
	r := reader(hashOrdered{st})
	anchorAUM, err := r.AUM(anchor)
	if err != nil {
		return nil, fmt.Errorf("log: reading anchor %v: %w", anchor, err)
	}
	var state *State
	switch anchorAUM.Kind {
	case types.KindGenesis:
		if err := verifySelfSigned(&anchorAUM, types.KindGenesis); err != nil {
			return nil, fmt.Errorf("log: anchor genesis record: %w", err)
		}
		if state, err = applyGenesis(&anchorAUM, anchor); err != nil {
			return nil, err
		}
	case types.KindCheckpoint:
		if err := verifySelfSigned(&anchorAUM, types.KindCheckpoint); err != nil {
			return nil, fmt.Errorf("log: anchor checkpoint: %w", err)
		}
		if state, err = stateFromCheckpoint(&anchorAUM, anchor); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("log: anchor %v is a %v record; only genesis or a checkpoint can anchor a chain",
			anchor, anchorAUM.Kind)
	}

	// What hangs from any copy of the anchor is on its chain.
	anchors, err := anchorCopies(r, anchor, &anchorAUM)
	if err != nil {
		return nil, err
	}
	state = state.at(anchors[0])
	res := &resolution{
		chain:     []types.Hash{anchors[0]},
		reachable: map[types.Hash]bool{},
		listed:    make(map[types.Identity]types.SigningKey, len(state.nodes)),
	}
	for _, h := range anchors {
		res.reachable[h] = true
	}
	if len(anchors) > 1 {
		res.copies = append(res.copies, anchors...)
	}
	for id, n := range state.nodes {
		if n.Signing != nil {
			res.listed[id] = *n.Signing
		}
	}
	// Revocations on a branch are probed against the chain's final state,
	// known only after the walk; the chain settles a branch's records as it
	// goes.
	type pendingOrphan struct {
		orphan  Orphan
		records []orphanRecord
		window  *State
		won     *branchKeys
		// lost is what a mutual branch withdraws, and clean the chain past
		// the fork without the records standing only by that: no other
		// settles its records.
		lost  *branchKeys
		clean *State
	}
	var orphans []*pendingOrphan
	var open []*pendingOrphan
	budget := maxOrphanRecords
	settleBudget := maxSettleChecks

	cur := anchors
	for range maxChainLength {
		valid, err := childrenOf(r, cur, state, res)
		if err != nil {
			return nil, err
		}
		if len(valid) == 0 {
			break
		}
		primary, mutual, won, err := pickPrimary(r, valid, state)
		if err != nil {
			return nil, err
		}
		found := len(orphans)
		for _, c := range valid {
			if c.hash == primary.hash {
				continue
			}
			if len(orphans) >= maxOrphanBranches {
				return nil, fmt.Errorf("log: more than %d forks off the chain; refusing to resolve",
					maxOrphanBranches)
			}
			po := &pendingOrphan{orphan: Orphan{Root: c.hash}, lost: mutual[c.hash]}
			if po.lost == nil {
				po.won = won
			}
			if po.records, err = branchRecords(r, c, state.at(*c.aum.Prev), &po.orphan, &budget, res); err != nil {
				return nil, err
			}
			orphans = append(orphans, po)
		}
		// The chain names the copy the record that won hangs from.
		res.chain[len(res.chain)-1] = *primary.aum.Prev
		parent := state.at(*primary.aum.Prev)
		next, err := parent.apply(&primary.aum, primary.hash, applyChain)
		if err != nil {
			var tooNew *SchemaTooNewError
			if errors.As(err, &tooNew) {
				// The chain ends here for this build. Keep and relay the
				// authorized record that explains why, but not what follows:
				// unverified records would let any member fill the disk.
				for _, h := range primary.copies {
					res.reachable[h] = true
					res.noteUnread(h)
				}
				res.tooNew = tooNew
				break
			}
			return nil, fmt.Errorf("log: applying record %v (%v): %w",
				primary.hash, primary.aum.Kind, err)
		}
		state = next
		for _, po := range orphans[found:] {
			po.window = state
			if po.lost != nil && po.lost.withdraws() {
				po.clean = parent
			}
			open = append(open, po)
		}
		var signed *signedRecord
		for _, po := range open {
			if po.clean == nil {
				continue
			}
			if signed == nil {
				sr, err := signaturesOf(r, &primary, nil)
				if err != nil {
					return nil, err
				}
				signed = &sr
			}
			signed.at = po.clean
			if !signed.undoneBy(po.lost) {
				po.clean = probed(po.clean, &primary.aum, primary.hash)
			}
		}
		open = slices.DeleteFunc(open, func(po *pendingOrphan) bool {
			at := state
			if po.clean != nil {
				at = po.clean
			}
			settle(at, po.records, &settleBudget)
			return !slices.ContainsFunc(po.records, func(o orphanRecord) bool { return !o.settled })
		})
		res.noteListed(state, &primary.aum)
		cur = primary.copies
		res.chain = append(res.chain, primary.hash)
		for _, h := range primary.copies {
			res.reachable[h] = true
		}
		if len(primary.copies) > 1 {
			res.copies = append(res.copies, primary.copies...)
		}
	}
	if len(res.chain) >= maxChainLength {
		return nil, fmt.Errorf("log: chain exceeds %d records; refusing to resolve", maxChainLength)
	}
	res.state = state

	for _, po := range orphans {
		o := &po.orphan
		window := po.window
		if window == nil {
			// The chain stopped at the fork, at a schema this build lacks.
			window = state
		}
		if err := judgeOrphan(r, po.records, window, state, po.won, o); err != nil {
			return nil, err
		}
		// Fork choice does not weigh it, so its removals stand until redone.
		unsettled := slices.ContainsFunc(po.records, func(o orphanRecord) bool { return o.revokes && !o.settled })
		if po.lost != nil && (len(o.Unrevoked) > 0 || po.clean != nil && unsettled) && o.Conflict == "" {
			o.Conflict = fmt.Sprintf("fork choice cannot weigh record %v against the chosen chain: admin keys removed on these branches signed them", o.Root)
		}
		res.orphans = append(res.orphans, *o)
	}
	if err := placeDisables(st, res); err != nil {
		return nil, err
	}
	return res, nil
}

func (res *resolution) noteUnread(h types.Hash) {
	if res.unread == nil {
		res.unread = map[types.Hash]bool{}
	}
	res.unread[h] = true
}

// noteListed records the member a chain record admits or rotates to, with
// its signing key in s, the state after it.
func (res *resolution) noteListed(s *State, a *types.AUM) {
	var id types.Identity
	switch {
	case a.Kind == types.KindAddNode && a.Node != nil:
		id = a.Node.Identity
	case a.Kind == types.KindRotateIdentity && a.NewIdentity != nil:
		id = *a.NewIdentity
	default:
		return
	}
	if n, ok := s.nodes[id]; ok && n.Signing != nil {
		res.listed[id] = *n.Signing
	}
}

// followsDisable reports whether a record's parent is a disable record.
func followsDisable(r reader, a *types.AUM) bool {
	if a.Prev == nil {
		return false
	}
	parent, err := r.AUM(*a.Prev)
	return err == nil && parent.Kind == types.KindDisable
}

// placeDisables takes in valid disable records the walk did not reach: one
// revealing a genesis break-glass secret ends the network wherever it hangs.
func placeDisables(r reader, res *resolution) error {
	hashes, err := r.Hashes()
	if err != nil {
		return err
	}
	slices.SortFunc(hashes, types.Hash.Compare)
	for _, h := range hashes {
		if res.reachable[h] {
			continue
		}
		aum, err := r.AUM(h)
		if err != nil {
			return fmt.Errorf("log: reading %v: %w", h, err)
		}
		if aum.Kind == types.KindDisable && res.state.ValidDisablement(aum.Secret[:]) {
			res.noteDisabled(h)
		}
	}
	return nil
}

// noteDisabled records a verified disable record, which nothing descends from.
func (res *resolution) noteDisabled(h types.Hash) {
	res.reachable[h] = true
	if res.disabled == nil {
		res.disabled = &DisabledError{At: h}
	}
}

// hashOrdered returns children in hash order, which pickPrimary needs: its
// rule is not transitive, so the result depends on input order.
type hashOrdered struct{ reader }

func (o hashOrdered) Children(h types.Hash) ([]types.Hash, error) {
	children, err := o.reader.Children(h)
	slices.SortFunc(children, types.Hash.Compare)
	return children, err
}

// candidate is a sibling record, already read and verified, with its copies:
// hash, the lowest, first.
type candidate struct {
	hash    types.Hash
	sigHash types.Hash
	aum     types.AUM
	copies  []types.Hash
}

// at returns s as it stands after h, a copy of the record s is the state
// after.
func (s *State) at(h types.Hash) *State {
	if s.head == h {
		return s
	}
	c := s.clone()
	c.head = h
	return c
}

// childrenOf verifies the records hanging from parents (copies of one
// record) against state, the state after it, and returns them with their
// copies gathered, in fork-choice order. Disable records are noted, not
// returned.
func childrenOf(r reader, parents []types.Hash, state *State, res *resolution) ([]candidate, error) {
	var children []types.Hash
	for _, p := range parents {
		ch, err := r.Children(p)
		if err != nil {
			return nil, err
		}
		children = append(children, ch...)
	}
	slices.SortFunc(children, types.Hash.Compare)
	var out []candidate
	index := map[types.Hash]int{}
	for _, ch := range children {
		child, err := r.AUM(ch)
		if err != nil {
			return nil, fmt.Errorf("log: reading %v: %w", ch, err)
		}
		if err := verifyAgainst(&child, state.at(*child.Prev)); err != nil {
			// Validity depends only on the parent hash, so a stored record
			// that fails now was never storable.
			return nil, fmt.Errorf("log: record %v (%v) is not authorized: %w",
				ch, child.Kind, err)
		}
		if child.Kind == types.KindDisable {
			res.noteDisabled(ch)
			continue
		}
		sh := child.SigHash()
		if i, ok := index[sh]; ok {
			out[i].copies = append(out[i].copies, ch)
			continue
		}
		index[sh] = len(out)
		out = append(out, candidate{hash: ch, sigHash: sh, aum: child, copies: []types.Hash{ch}})
	}
	slices.SortFunc(out, func(x, y candidate) int { return x.sigHash.Compare(y.sigHash) })
	return out, nil
}

// stateFromCheckpoint builds state from a checkpoint used as a bootstrap
// anchor.
func stateFromCheckpoint(a *types.AUM, hash types.Hash) (*State, error) {
	if err := checkWritten(a, a.State.Schema); err != nil {
		return nil, err
	}
	return adoptSnapshot(a.State, hash, "checkpoint")
}
