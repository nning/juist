package log

import (
	"errors"
	"fmt"

	"github.com/nning/juist/types"
)

// An Orphan is a branch that lost fork choice.
type Orphan struct {
	// Root is the sibling record where the branch diverges from the chain.
	Root types.Hash

	// Records are the branch's records, oldest first.
	Records []types.Hash

	// Conflict explains why the branch cannot simply be reissued on the
	// current head, or is empty if it can.
	Conflict string

	// Unrevoked are the branch's revocations that lost fork choice but can be
	// reissued on the current head. Unlike a conflict they do not stop the
	// network.
	Unrevoked []types.Hash

	// Settled are the branch's records whose change the chain made in effect
	// past the fork, once at least: nothing is left to redo of them.
	Settled []types.Hash
}

// floorBranch returns the root of the first orphaned branch with a record at
// epoch floor or past it, or zero.
func floorBranch(st reader, orphans []Orphan, floor uint64) (types.Hash, error) {
	for _, o := range orphans {
		for _, h := range o.Records {
			aum, err := st.AUM(h)
			if err != nil {
				return types.Hash{}, err
			}
			if aum.Epoch != nil && aum.Epoch.Epoch >= floor {
				return o.Root, nil
			}
		}
	}
	return types.Hash{}, nil
}

// An orphanRecord is a record on a branch that lost fork choice.
type orphanRecord struct {
	c candidate
	// branch is the state the record applies to on its branch.
	branch *State
	// parent indexes the record it hangs from among its branch's, -1 for the
	// branch's root.
	parent  int
	revokes bool
	settled bool
}

// branchRecords lists the records of the branch at c, parents first, each
// verified against branch: an unauthorized one is a corrupt store, not a
// fork. Past budget the branch is too large, said in o.
func branchRecords(r reader, c candidate, branch *State, o *Orphan, budget *int, res *resolution) ([]orphanRecord, error) {
	var out []orphanRecord
	var walk func(c candidate, branch *State, parent int) error
	walk = func(c candidate, branch *State, parent int) error {
		if *budget <= 0 {
			if o.Conflict == "" {
				o.Conflict = fmt.Sprintf("branch exceeds %d records; too large to analyze", maxOrphanRecords)
			}
			return nil
		}
		*budget--
		next, err := branch.apply(&c.aum, c.hash, applyChain)
		tooNew := errors.As(err, new(*SchemaTooNewError))
		if err != nil && !tooNew {
			return fmt.Errorf("log: applying branch record %v (%v): %w", c.hash, c.aum.Kind, err)
		}
		for _, cp := range c.copies {
			res.reachable[cp] = true
		}
		i := len(out)
		out = append(out, orphanRecord{c: c, branch: branch, parent: parent, revokes: branch.Revokes(&c.aum)})
		if tooNew {
			// What follows is unread, as past an upgrade on the chain.
			for _, cp := range c.copies {
				res.noteUnread(cp)
			}
			return nil
		}
		children, err := childrenOf(r, c.copies, next, res)
		if err != nil {
			return err
		}
		for _, ch := range children {
			if err := walk(ch, next.at(*ch.aum.Prev), i); err != nil {
				return err
			}
		}
		return nil
	}
	return out, walk(c, branch, -1)
}

// settle marks the records whose change s, a state on the chain past their
// fork, holds, within budget.
func settle(s *State, records []orphanRecord, budget *int) {
	for i := range records {
		if *budget <= 0 {
			return
		}
		if !records[i].settled {
			*budget--
			records[i].settled = s.inEffect(&records[i].c.aum, records[i].revokes)
		}
	}
}

// judgeOrphan decides which of a branch's records conflict and which
// revocations are to be redone. A revocation is probed against the chain's
// head, a change that withdraws nothing against window, the state after the
// record it lost to: whether it disagrees with what was made at once, not
// with what came after. A record settled is neither. won is what the
// winner's branch withdraws, nil where fork choice could not weigh it: a
// record standing only by that authority is lost, neither redone nor a
// conflict.
func judgeOrphan(r reader, records []orphanRecord, window, head *State, won *branchKeys, o *Orphan) error {
	windows := make([]*State, len(records))
	heads := make([]*State, len(records))
	for i, rec := range records {
		h, aum := rec.c.hash, rec.c.aum
		o.Records = append(o.Records, h)
		w, hd := window, head
		if rec.parent >= 0 {
			w, hd = windows[rec.parent], heads[rec.parent]
		}
		if rec.settled {
			o.Settled = append(o.Settled, h)
		}
		withdrawn := false
		if won != nil {
			sr, err := signersOf(r, rec)
			if err != nil {
				return err
			}
			withdrawn = sr.undoneBy(won)
		}
		judged := rec.revokes && !rec.settled && !withdrawn
		switch {
		case judged && hd == nil:
			if o.Conflict == "" {
				o.Conflict = fmt.Sprintf("record %v revokes %s and would be discarded", h, revocationSubject(&aum))
			}
		case judged && hd.alreadyRevoked(&aum):
			// Lost, but what it withdraws is withdrawn on the chosen chain
			// too: two admins removing one device at once.
		case judged:
			next, err := hd.apply(&aum, h, applyProbe)
			if err != nil {
				if o.Conflict == "" {
					o.Conflict = fmt.Sprintf("record %v revokes %s and cannot be reissued on the chosen chain: %v",
						h, revocationSubject(&aum), err)
				}
				hd = nil
			} else {
				o.Unrevoked = append(o.Unrevoked, h)
				hd = next
			}
		default:
			hd = probed(hd, &aum, h)
		}
		switch {
		case w == nil:
			// Already conflicting further up; nothing more to learn.
		case rec.revokes || rec.settled || withdrawn:
			w = probed(w, &aum, h)
		case aum.Kind == types.KindSchemaUpgrade && *aum.Schema > types.CurrentSchema:
			// Past this build: nothing here to disagree with.
		default:
			next, err := w.apply(&aum, h, applyProbe)
			if err != nil && o.Conflict == "" {
				o.Conflict = fmt.Sprintf("record %v (%v) cannot be reissued on the chosen chain: %v", h, aum.Kind, err)
			}
			w = next
		}
		windows[i], heads[i] = w, hd
	}
	return nil
}

// probed is s with a applied as a probe, or s where it does not apply.
func probed(s *State, a *types.AUM, h types.Hash) *State {
	if s == nil {
		return nil
	}
	if next, err := s.apply(a, h, applyProbe); err == nil {
		return next
	}
	return s
}

// signaturesOf is a record's signatures, every copy's, applying to at.
func signaturesOf(r reader, c *candidate, at *State) (signedRecord, error) {
	signed := map[types.Identity]bool{}
	for _, h := range c.copies {
		cp, err := r.AUM(h)
		if err != nil {
			return signedRecord{}, fmt.Errorf("log: reading %v: %w", h, err)
		}
		for j := range cp.Signatures {
			signed[cp.Signatures[j].KeyID] = true
		}
	}
	return signedRecord{aum: &c.aum, signed: signed, at: at}, nil
}

// signersOf is a branch record's signatures, as fork choice weighs them.
func signersOf(r reader, rec orphanRecord) (signedRecord, error) {
	if byContent(rec.branch) {
		return signaturesOf(r, &rec.c, rec.branch)
	}
	return signaturesOf(r, &rec.c, nil)
}

func revocationSubject(a *types.AUM) string {
	switch {
	case a.Kind == types.KindSetNodeRoutes && a.Subject != nil:
		return "the admin role of " + a.Subject.ShortString()
	case a.Kind == types.KindSetVouchers:
		return "vouching authority (a raised vouching threshold)"
	case a.Kind == types.KindSetHolder:
		return "authority of " + a.Holder.Name + " (fewer votes, or more keys needed)"
	case a.Kind == types.KindSetQuorum:
		return "authority of every smaller coalition (a raised quorum)"
	case a.Subject != nil:
		return a.Subject.ShortString()
	}
	return "an unnamed subject"
}
