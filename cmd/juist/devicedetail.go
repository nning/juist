package main

import (
	"cmp"
	"fmt"
	"strings"
	"time"

	"github.com/nning/juist/ipc"
	"github.com/nning/juist/trust/log"
	"github.com/nning/juist/types"
)

// showDevice is "juist devices DEVICE": one device, a line for each thing
// known of it.
func (a *app) showDevice(arg string) error {
	auth, err := a.networkLog()
	if err != nil {
		return err
	}
	state := auth.State()
	self, hasDevice, err := a.selfID()
	if err != nil {
		return err
	}
	if hasDevice && !state.IsMember(self) {
		a.removedHere(state)
		return nil
	}
	node, err := resolveDevice(state, arg)
	if err != nil {
		return err
	}
	isSelf := hasDevice && node.Identity == self
	now := a.now()
	var dev ipc.Device
	for _, d := range ipc.DevicesOf(state, now.Unix()) {
		if d.Identity == node.Identity {
			dev = d
		}
	}

	var st *ipc.Status
	var detail *ipc.DeviceDetail
	if n, err := a.openNode(); err == nil {
		if st = liveStatus(n); st != nil && !st.InNetwork {
			st = nil
		}
		if d := daemonOf(n); st != nil && d != nil {
			if resp, err := d.call(ipc.Request{Command: ipc.CmdDevices}); err == nil {
				detail = &ipc.DeviceDetail{Identity: node.Identity}
				for i := range resp.Devices {
					if resp.Devices[i].Identity == node.Identity {
						detail = &resp.Devices[i]
					}
				}
			}
		}
	}

	name := cmp.Or(dev.Name, node.Identity.ShortString())
	if isSelf {
		name += " (this device)"
	}
	a.printf("%s\n", a.bold(name))
	a.field("Addresses", "%s", strings.Join(nonEmpty(dev.V4, dev.V6), "  "))
	if st != nil && !isSelf {
		a.field("Reached", "%s", a.reachedVia(dev, st, detail))
	}
	if detail != nil && !isSelf {
		a.field("Last heard", "%s", lastHeard(detail.Heard, now))
	}
	if detail != nil {
		a.field("juist", "%s", juistOf(detail))
	}
	if schema := buildOf(st, node.Identity, isSelf); schema != 0 {
		a.field("Schema", "%d", schema)
	}
	a.field("Signing", "%s", signingAt(state.Schema()))
	a.field("Recipient", "%s", recipientAt(state.Schema()))
	a.field("Group key", "%s", types.SuiteAt(state.Schema()))
	if detail != nil && !isSelf {
		a.field("Pair key", "%s", pairKey(detail))
	}
	if state.Schema() == types.SchemaNewKeys && st != nil {
		if announced, ok := a.announcedNewKeys(state, name); ok {
			a.field("New keys", "%s", announced)
		}
	}
	a.field("Roles", "%s", describeGrant(dev.Roles, dev.Subnets, len(dev.Names) > 0, len(dev.Published)))
	return nil
}

// lastHeard says when, in Unix seconds, and how long before now; unknown
// for zero.
func lastHeard(heard int64, now time.Time) string {
	if heard == 0 {
		return "unknown"
	}
	t := time.Unix(heard, 0)
	return t.Format("2006-01-02 15:04") + " (" + ago(now.Sub(t)) + ")"
}

func juistOf(d *ipc.DeviceDetail) string {
	if d.Version == "" {
		return "unknown"
	}
	return strings.Join(nonEmpty(d.Version, d.Platform), ", ")
}

// reachedVia says how the last check reached dev, by which relay, and at
// which address where direct.
func (a *app) reachedVia(dev ipc.Device, st *ipc.Status, detail *ipc.DeviceDetail) string {
	reach := map[types.Identity]ipc.PeerReach{}
	for _, r := range st.Reach {
		reach[r.Identity] = r
	}
	out := a.describeReach(dev, false, st, reach)
	r := reach[dev.Identity]
	switch {
	case !r.Live:
	case r.Direct && detail != nil && detail.Endpoint != "":
		out += ", " + detail.Endpoint
	case !r.Direct:
		out += " via " + cmp.Or(r.Relay, "a relay")
	}
	return out
}

// buildOf is the newest schema the device's juist implements, as its
// announcement says, or this build's for this device; zero where unknown.
func buildOf(st *ipc.Status, id types.Identity, self bool) types.SchemaVersion {
	if self {
		return types.CurrentSchema
	}
	if st == nil {
		return 0
	}
	for _, b := range st.Builds {
		if b.Identity == id {
			return b.Schema
		}
	}
	for _, d := range st.Devices {
		if d.Identity == id {
			return d.Build
		}
	}
	return 0
}

func signingAt(v types.SchemaVersion) string {
	if v >= types.SchemaMLDSA87 {
		return "ML-DSA-87"
	}
	return "ML-DSA-44"
}

func recipientAt(v types.SchemaVersion) string {
	if v >= types.SchemaMLDSA87 {
		return "MLKEM1024-P384"
	}
	return "MLKEM768-X25519"
}

// pairKey says which pair key the tunnel uses and what made it.
func pairKey(d *ipc.DeviceDetail) string {
	switch {
	case !d.Installed:
		return "unknown"
	case d.Group:
		return "none, the group key"
	case d.Pair == 0:
		return "none"
	case d.KEMs:
		return fmt.Sprintf("generation %d, of ML-KEM-1024, FrodoKEM-976 and MLKEM1024-P384", d.Pair)
	case d.Ephemeral:
		return fmt.Sprintf("generation %d, of ML-KEM-768 to a key drawn for it", d.Pair)
	default:
		return fmt.Sprintf("generation %d, of ML-KEM-768", d.Pair)
	}
}

// announcedNewKeys says whether the device named name announced its new
// keys, as juistd knows them; ok is false where it cannot tell.
func (a *app) announcedNewKeys(state *log.State, name string) (string, bool) {
	_, missing, err := a.newKeys(state)
	if err != nil {
		return "", false
	}
	for _, m := range missing {
		if m == strings.TrimSuffix(name, " (this device)") {
			return a.paint("33", "not announced"), true
		}
	}
	return "announced", true
}

func nonEmpty(s ...string) []string {
	var out []string
	for _, x := range s {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}
