package main

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nning/juist/internal/changelog"
	"github.com/nning/juist/internal/keys"
	"github.com/nning/juist/ipc"
	"github.com/nning/juist/trust/log"
	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

func logFamily() family {
	return family{name: "juist log", intro: `Inspect the membership log: the signed chain of every change, which each
device holds and verifies.`, subs: []subcommand{
		{name: "show", run: logShow, forms: [][2]string{{"", "list the changes"},
			{"show N|HASH", "what one change did, and who signed it; -1 is the last"}}},
		{name: "verify", run: logVerify, forms: [][2]string{{"verify [FILE]", "re-verify the log, or check a change file"}}},
		{name: "checkpoint", run: logCheckpoint, forms: [][2]string{{"checkpoint", "record the whole current state as one change"}}},
		{name: "upgrade", run: logUpgrade, forms: [][2]string{{"upgrade", "raise the network to this build's record schema"}}},
	}}
}

func cmdLog(a *app, args []string) error { return logFamily().run(a, args) }

func logShow(a *app, args []string) error {
	s := spec{name: "juist log", args: "[SUBCOMMAND] | show N|HASH", max: 1, backwards: true, about: logFamily().about()}
	pos, err := a.parse(s, newFlags(s.name), args)
	if err != nil {
		return err
	}
	auth, err := a.networkLog()
	if err != nil {
		return err
	}
	chain, err := a.node.chain()
	if err != nil {
		return err
	}
	entries := changelog.Of(chain, auth.State().Admins())
	ipc.MakePrintable(entries)
	if len(pos) == 1 {
		return a.showChange(chain, entries, pos[0])
	}
	for i, e := range entries {
		a.printf("%4d  %-44s %s\n", i, e.What, a.dim(e.Hash.String()[:12]))
		a.printf("      %s\n", a.dim(strings.Join(append([]string{"approved by " + strings.Join(e.Signers, ", ")},
			a.changeTimes(&chain[i], e.Hash, false)...), ", ")))
	}
	a.printf("%s\n", a.dim(count(len(chain), "change")))
	a.reportLogHealth(auth)
	return nil
}

// showChange says what the change arg names did, to the state before it.
func (a *app) showChange(chain []types.AUM, entries []changelog.Entry, arg string) error {
	i, err := findChange(entries, arg)
	if err != nil {
		return err
	}
	var before *log.State
	if i > 0 {
		prior, err := log.FromRecords(log.NewMemStorage(), chain[:i])
		if err != nil {
			return err
		}
		before = prior.State()
	}
	e := entries[i]
	a.printf("%4d  %s\n", i, e.What)
	for _, line := range effect(&chain[i], before, a.now().Unix()) {
		a.printf("      %s\n", line)
	}
	if len(e.Signers) > 0 {
		keys := make([]string, len(chain[i].Signatures))
		for j, sig := range chain[i].Signatures {
			keys[j] = sig.KeyID.ShortString()
		}
		a.printf("      approved by %s, with %s\n", strings.Join(e.Signers, ", "), strings.Join(keys, ", "))
	}
	for _, line := range a.changeTimes(&chain[i], e.Hash, true) {
		a.printf("      %s\n", line)
	}
	a.printf("      %s\n", a.dim("hash "+e.Hash.String()))
	return nil
}

// changeTimes says when a change was written, by its author's clock, and when
// this device took it in, as far as either is known; whole gives the seconds
// and the author's clock.
func (a *app) changeTimes(aum *types.AUM, h types.Hash, whole bool) []string {
	layout := "2006-01-02 15:04"
	if whole {
		layout += ":05"
	}
	var out []string
	var written time.Time
	if aum.Written > 0 {
		written = time.Unix(int64(aum.Written), 0)
		if whole {
			out = append(out, "written "+written.Format(layout)+" by the author's clock")
		} else {
			out = append(out, "written "+written.Format(layout))
		}
	}
	if at, ok := a.node.takenIn(h); ok {
		if !whole && !written.IsZero() && at.Format(time.DateOnly) == written.Format(time.DateOnly) {
			layout = "15:04"
		}
		out = append(out, "taken in "+at.Format(layout))
	}
	return out
}

// findChange is the index of the change arg names: its number as juist log
// lists it, -N counting back from the last, or the start of its hash.
func findChange(entries []changelog.Entry, arg string) (int, error) {
	if n, err := strconv.Atoi(arg); err == nil {
		i := n
		if strings.HasPrefix(arg, "-") {
			i += len(entries)
		}
		if i < 0 || i >= len(entries) {
			return 0, fmt.Errorf("no change %s: the log has 0 to %d, or %d to -1", arg, len(entries)-1, -len(entries))
		}
		return i, nil
	}
	found := -1
	for i, e := range entries {
		if arg != "" && strings.HasPrefix(e.Hash.String(), strings.ToUpper(arg)) {
			if found >= 0 {
				return 0, fmt.Errorf("%s matches more than one change; give more of the hash", arg)
			}
			found = i
		}
	}
	if found < 0 {
		return 0, fmt.Errorf("no change %s in the log", arg)
	}
	return found, nil
}

func logVerify(a *app, args []string) error {
	s := spec{name: "juist log verify", args: "[FILE...]", max: -1, about: `
Verify the stored log from its start, and that this device can open the
group secret. With FILEs, say what each change needs and whether it applies.`}
	files, err := a.parse(s, newFlags(s.name), args)
	if err != nil {
		return err
	}
	auth, err := a.networkLog()
	if err != nil {
		return err
	}
	state := auth.State()
	chain, err := auth.Chain()
	if err != nil {
		return err
	}
	a.field("Network", "%s", ipc.Printable(state.Network()))
	a.field("Genesis", "%v", state.GenesisHash())
	a.field("Head", "%v", state.Head())
	a.field("Chain", "%s from %v", count(len(chain), "change"), auth.Anchor().String()[:12])
	a.field("Epoch", "%d", state.Epoch())
	a.field("Quorum", "%d of %s", state.Quorum(), count(state.TotalVotes(), "vote"))
	a.field("Schema", "%v", state.Schema())
	a.field("Devices", "%d", len(state.Nodes()))
	if st := liveStatus(a.node); st != nil {
		// The daemon holds this device's keys and has already tried.
		if st.EpochError != "" {
			a.warn("cannot open the group secret: %s", st.EpochError)
		} else if st.InNetwork && !st.NotMember {
			a.ok("group secret: ok")
		}
		if st.Alarm != "" {
			a.alarm("%s", st.Alarm)
		}
	} else if err := a.home.checkGroupSecret(state); err != nil {
		a.warn("cannot open the group secret: %v", err)
	} else if k, _ := a.home.optionalNodeKeys(); k != nil && state.IsMember(k.Identity.Public()) {
		a.ok("group secret: ok")
	}
	if auth.Alarm() == nil {
		a.ok("log: ok")
	}
	a.reportLogHealth(auth)

	for _, path := range files {
		a.printf("\n")
		aum, err := readRecordFile(a.path(path))
		if err != nil {
			return err
		}
		a.printf("%s: %s\n", path, describeKind(aum.Kind))
		for _, line := range effect(&aum, state, a.now().Unix()) {
			a.printf("  %s\n", line)
		}
		if aum.Prev != nil && *aum.Prev != state.Head() {
			a.printf("  outdated: applying it forks the log\n")
		}
		sst := state.SignatureStatus(&aum)
		if sst.Authorized() {
			a.printf("  approved\n")
		} else {
			a.reportStatus(path, sst, state.Admins(), &aum)
		}
		// Missing votes are said above; what is asked here is whether the
		// change itself would apply once it has them.
		switch _, err := log.NewBuilder(state).Check(&aum); {
		case err != nil:
			a.printf("  does not apply: %s\n", strings.TrimPrefix(err.Error(), "log: "))
		case sst.Authorized():
			a.printf("  applies\n")
		default:
			a.printf("  applies once approved\n")
		}
	}
	return nil
}

func logUpgrade(a *app, args []string) error {
	s := spec{name: "juist log upgrade", about: `
Raise the network to this build's record schema once every device supports
it (see juist devices). --force raises it anyway; devices on older builds stop
until updated. --when-ready, for timers, raises it without asking once every
device is ready, and does nothing before. The move to ML-DSA-87 takes two
upgrades; the second needs every device's new keys and every admin key, and
runs on a member that holds one of them.`}
	fs := newFlags(s.name)
	yes := fs.Bool("yes", false, "do not ask")
	force := fs.Bool("force", false, "raise it even if devices are not ready")
	whenReady := fs.Bool("when-ready", false, "raise it without asking if every device is ready")
	if _, err := a.parse(s, fs, args); err != nil {
		return err
	}
	if *force && *whenReady {
		return a.usageErr("--force cannot be used with --when-ready")
	}
	auth, err := a.networkLog()
	if err != nil {
		return err
	}
	state := auth.State()
	cur := state.Schema()
	if cur >= types.CurrentSchema {
		if !*whenReady {
			a.ok("unchanged: at %v", cur)
		}
		return nil
	}
	to := upgradeTarget(cur)
	cutOver := to == types.SchemaMLDSA87
	var st *ipc.Status
	if !*force || cutOver {
		n, err := a.openNode()
		if err != nil {
			return err
		}
		if st = liveStatus(n); st == nil || !st.InNetwork || st.NotMember {
			if cutOver {
				return fmt.Errorf("cannot learn the devices' new keys: no juistd of this network here\n" +
					"hint: run it on a member that holds an admin key")
			}
			return fmt.Errorf("cannot tell which schema each device supports: no juistd of this network here\n" +
				"hint: run it on a member, or raise it anyway: juist log upgrade --force")
		}
	}
	if !*force {
		if lag := unready(state, st, to); len(lag) > 0 {
			if *whenReady {
				return nil
			}
			return fmt.Errorf("not every device supports %v: %s\n"+
				"hint: update them, or raise it anyway: juist log upgrade --force", to, strings.Join(lag, ", "))
		}
	}
	var aum types.AUM
	if cutOver {
		keys, missing, kerr := a.newKeys(state)
		if kerr != nil {
			return kerr
		}
		if len(missing) > 0 {
			if *whenReady {
				return nil
			}
			return fmt.Errorf("not every device has announced its new keys: %s\n"+
				"hint: bring them online, or remove them: juist remove DEVICE", strings.Join(missing, ", "))
		}
		aum, err = auth.Builder().CutOver(keys, sealer())
	} else {
		aum, err = auth.Builder().SchemaUpgrade(to)
	}
	if err != nil {
		return errors.New(strings.TrimPrefix(err.Error(), "log: "))
	}
	if *whenReady {
		if _, err := a.signLocally(&aum, auth); err != nil {
			return err
		}
		if len(aum.Signatures) > 0 && !state.SignatureStatus(&aum).Authorized() {
			if cutOver {
				return fmt.Errorf("raising %v to %v needs every admin key\nhint: juist log upgrade", cur, to)
			}
			return fmt.Errorf("raising %v to %v needs votes of other admins\nhint: juist log upgrade", cur, to)
		}
	} else {
		if *force {
			a.warn("raising %v to %v; devices on older builds stop until updated", cur, to)
		} else {
			a.warn("raising %v to %v, which cannot be undone", cur, to)
		}
		if err := a.proceed(*yes, "continue?"); err != nil {
			return err
		}
	}
	file := "schema-upgrade.rec"
	if cutOver {
		file = "cut-over.rec"
	}
	_, err = a.submit(auth, &change{aum: aum, file: file, done: fmt.Sprintf("upgraded to %v", to)})
	return err
}

// upgradeTarget is the schema juist log upgrade raises cur to: the cut-over
// to ML-DSA-87 is a step of its own.
func upgradeTarget(cur types.SchemaVersion) types.SchemaVersion {
	if cur < types.SchemaNewKeys {
		return types.SchemaNewKeys
	}
	return types.CurrentSchema
}

// newKeys are the members' new keys juistd knows, and the names of those
// whose it does not.
func (a *app) newKeys(state *log.State) ([]types.MemberKeys, []string, error) {
	d, err := a.daemon()
	if err != nil {
		return nil, nil, err
	}
	resp, err := d.call(ipc.Request{Command: ipc.CmdNewKeys})
	if err != nil {
		return nil, nil, err
	}
	known := map[types.Identity]types.MemberKeys{}
	for _, k := range resp.NewKeys {
		known[k.Identity] = k
	}
	var keys []types.MemberKeys
	var missing []string
	for _, n := range state.Nodes() {
		k, ok := known[n.Identity]
		if !ok || k.Validate() != nil || !k.EndorsedFor(&n) {
			missing = append(missing, cmp.Or(n.Name, n.Identity.ShortString()))
			continue
		}
		keys = append(keys, k)
	}
	return keys, missing, nil
}

// unready names the members whose juist st does not know to implement to,
// expired ones included, as "nas (20)", or "phone (-)" where no announcement
// says.
func unready(state *log.State, st *ipc.Status, to types.SchemaVersion) []string {
	builds := map[types.Identity]types.SchemaVersion{}
	for _, d := range st.Devices {
		builds[d.Identity] = d.Build
	}
	for _, b := range st.Builds {
		builds[b.Identity] = b.Schema
	}
	var lag []string
	for _, d := range byAddress(ipc.DevicesOf(state, 0)) {
		b := builds[d.Identity]
		if b >= to {
			continue
		}
		said := "-"
		if b != 0 {
			said = strconv.Itoa(int(b))
		}
		lag = append(lag, fmt.Sprintf("%s (%s)", cmp.Or(d.Name, d.Identity.ShortString()), said))
	}
	return lag
}

// upgradeNote says that every device implements this build's schema, which
// is above the network's, where a key in this keystore is one of its admins';
// before the cut-over, which devices have not announced their new keys.
func (a *app) upgradeNote(st *ipc.Status, several bool) []line {
	auth, err := a.networkLog()
	if err != nil {
		return nil
	}
	state := auth.State()
	to := upgradeTarget(state.Schema())
	if state.Schema() >= types.CurrentSchema || len(unready(state, st, to)) > 0 || len(state.Nodes()) > types.MaxNodesAt(to) {
		return nil
	}
	files, err := a.home.adminKeyFiles()
	if err != nil || !slices.ContainsFunc(files, func(k adminKeyFile) bool {
		_, admin := state.Admin(k.priv.Public())
		return admin
	}) {
		return nil
	}
	if to == types.SchemaMLDSA87 {
		_, missing, err := a.newKeys(state)
		if err != nil {
			return nil
		}
		if len(missing) > 0 {
			return []line{{kind: lineHint, apart: true, text: "not every device has announced its new keys: " + strings.Join(missing, ", ")}}
		}
	}
	cmd := "juist log upgrade"
	if several {
		cmd += " " + a.network
	}
	return []line{{kind: lineHint, apart: true, text: fmt.Sprintf("every device supports %v: %s", to, cmd)}}
}

func logCheckpoint(a *app, args []string) error {
	s := spec{name: "juist log checkpoint", about: `
Record the whole current state as one change. Every device checks it against
its own history. juist records one by itself every 256 changes.`}
	if _, err := a.parse(s, newFlags(s.name), args); err != nil {
		return err
	}
	auth, err := a.networkLog()
	if err != nil {
		return err
	}
	if err := unsettled(a.node, auth); err != nil {
		return err
	}
	aum, err := auth.Builder().Checkpoint()
	if err != nil {
		return err
	}
	_, err = a.submit(auth, &change{aum: aum, file: "checkpoint.rec", done: "checkpoint recorded"})
	return err
}

func (a *app) reportLogHealth(auth *log.Authority) {
	for _, o := range auth.Orphans() {
		if len(o.Unrevoked) > 0 && auth.Alarm() != nil {
			a.warn("%s lost to a concurrent change, not in effect; redoing it adopts the chain shown, so check who signed it first",
				count(len(o.Unrevoked), "revocation"))
		} else if len(o.Unrevoked) > 0 {
			a.warn("%s lost to a concurrent change, not in effect; an admin must redo it",
				count(len(o.Unrevoked), "revocation"))
		}
		// A checkpoint, or a change the chain holds, has nothing to redo.
		lost := slices.DeleteFunc(slices.Clone(o.Records), func(h types.Hash) bool {
			r, err := auth.Record(h)
			return slices.Contains(o.Unrevoked, h) || slices.Contains(o.Settled, h) || err == nil && r.Kind == types.KindCheckpoint
		})
		if o.Conflict == "" && len(lost) > 0 {
			a.warn("%s lost to a concurrent change, not applied; redo if wanted", count(len(lost), "change"))
		}
	}
	if alarm := auth.Alarm(); alarm != nil {
		a.alarm("%v", alarm)
	}
	if d := auth.Disabled(); d != nil {
		a.alarm("the network was ended with a break-glass secret, in record %s", d.At.String()[:12])
	}
}

// checkGroupSecret opens this device's wrap of the current epoch secret. It is
// not a formality: nothing in the log can prove a wrap was sealed to the right
// key, so this is the only place that is found out.
func (h *home) checkGroupSecret(state *log.State) error {
	k, err := h.nodeKeys()
	if keys.Missing(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading this device's keys: %w", err)
	}
	if !state.IsMember(k.Identity.Public()) {
		return nil
	}
	_, err = secrets.Open(state.EpochRecord(), k.Identity.Public(), k.Recipient)
	return err
}
