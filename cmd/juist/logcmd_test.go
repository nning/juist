package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nning/juist/ipc"
	"github.com/nning/juist/types"
)

// olderNetwork is a network founded by laptop's juistd at schema v, once
// juistd says which schema laptop implements.
func olderNetwork(t *testing.T, v types.SchemaVersion) *daemonDevice {
	t.Helper()
	laptop := newDaemonDevice(t, nil)
	laptop.genesisSchema = v
	laptop.mustRun("create", "home", "--device", "laptop")
	self := statusOfDaemon(t, laptop).Self
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		st := statusOfDaemon(t, laptop)
		if slices.Contains(st.Builds, ipc.Build{Identity: self, Schema: types.CurrentSchema}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("juistd says no build of its own device: %v", st.Builds)
		}
	}
	if got := daemonLog(t, laptop).State().Schema(); got != v {
		t.Fatalf("the network starts at %v", got)
	}
	return laptop
}

// The move to ML-DSA-87 takes two upgrades: the members announce their new
// keys, then the cut-over takes them.
func TestLogUpgradeWhenEveryDeviceIsReady(t *testing.T) {
	t.Parallel()
	laptop := olderNetwork(t, types.SchemaNewKeys-1)
	for _, to := range []types.SchemaVersion{types.SchemaNewKeys, types.SchemaMLDSA87} {
		mustContain(t, laptop.mustRun("health"), "every device supports "+to.String()+": juist log upgrade")
		mustContain(t, laptop.mustRun("log", "upgrade", "--when-ready"), "upgraded to "+to.String())
		if got := daemonLog(t, laptop).State().Schema(); got != to {
			t.Fatalf("the network is at %v", got)
		}
	}
	if out := laptop.mustRun("log", "upgrade", "--when-ready"); out != "" {
		t.Fatalf("--when-ready said, at the current schema: %q", out)
	}
}

// A device juistd has heard nothing of holds the upgrade back as one that
// announced an older schema does.
func TestLogUpgradeWaitsForEveryDevice(t *testing.T) {
	t.Parallel()
	older := types.SchemaNewKeys - 1
	laptop := olderNetwork(t, older)
	joinPhone(t, laptop)

	_, err := laptop.run("log", "upgrade", "--yes")
	if err == nil || !strings.Contains(err.Error(), "not every device supports "+types.SchemaNewKeys.String()+": phone (-)") ||
		!strings.Contains(err.Error(), "juist log upgrade --force") {
		t.Fatalf("upgrade with phone unheard: %v", err)
	}
	if out := laptop.mustRun("log", "upgrade", "--when-ready"); out != "" {
		t.Fatalf("--when-ready said, while phone lags: %q", out)
	}
	if got := daemonLog(t, laptop).State().Schema(); got != older {
		t.Fatalf("raised to %v while phone lags", got)
	}
	if out := laptop.mustRun("health"); strings.Contains(out, "juist log upgrade") {
		t.Fatalf("health suggests the upgrade while phone lags:\n%s", out)
	}
	if _, err := laptop.run("log", "upgrade", "--force", "--when-ready"); err == nil {
		t.Fatal("--force and --when-ready were taken together")
	}
	mustContain(t, laptop.mustRun("log", "upgrade", "--force", "--yes"), "upgraded to "+types.SchemaNewKeys.String())
}

func joinPhone(t *testing.T, laptop *daemonDevice) {
	t.Helper()
	inv := laptop.start("invite", "--no-lan", "--port", "0", "--yes")
	newCLI(t).mustRun("join", inv.waitFor(t, linkRE)[1], "--name", "phone")
	if out, err := inv.wait(t); err != nil {
		t.Fatalf("invite: %v\n%s", err, out)
	}
}

// The cut-over cannot be forced past a member whose new keys are unknown: it
// names them.
func TestLogUpgradeCutOverNamesWhoIsMissing(t *testing.T) {
	t.Parallel()
	laptop := olderNetwork(t, types.SchemaNewKeys)
	joinPhone(t, laptop)
	_, err := laptop.run("log", "upgrade", "--force", "--yes")
	if err == nil || !strings.Contains(err.Error(), "not every device has announced its new keys: phone") {
		t.Fatalf("cut-over with phone unheard: %v", err)
	}
	if out := laptop.mustRun("log", "upgrade", "--when-ready"); out != "" {
		t.Fatalf("--when-ready said, while phone's keys are unknown: %q", out)
	}
	if got := daemonLog(t, laptop).State().Schema(); got != types.SchemaNewKeys {
		t.Fatalf("raised to %v without phone's keys", got)
	}
}

// Where every device runs a juist that can cut over, juist health names
// those whose new keys the cut-over still waits for, and suggests it only
// once none is missing.
func TestHealthNamesTheDevicesWithoutNewKeys(t *testing.T) {
	t.Parallel()
	laptop := olderNetwork(t, types.SchemaNewKeys)
	joinPhone(t, laptop)
	st := statusOfDaemon(t, laptop)
	for _, n := range daemonLog(t, laptop).State().Nodes() {
		if n.Name == "phone" {
			st.Builds = append(st.Builds, ipc.Build{Identity: n.Identity, Schema: types.CurrentSchema})
		}
	}
	var out syncBuffer
	a := laptop.cli.app(&out, "")
	a.home, a.socket, a.socketExplicit = laptop.cli.home2(), laptop.sock, true
	a.health(st, "", false)
	mustContain(t, out.String(), "hint: not every device has announced its new keys: phone\n")
	if strings.Contains(out.String(), "every device supports") {
		t.Fatalf("health suggests the cut-over while phone's keys are missing:\n%s", out.String())
	}
}

// The cut-over takes every admin key, not a quorum.
func TestLogUpgradeCutOverNeedsEveryAdminKey(t *testing.T) {
	t.Parallel()
	laptop := olderNetwork(t, types.SchemaNewKeys)
	_, bob := adminKeyOf(t, "bob")
	laptop.mustRun("admins", "add", "bob", bob)
	_, err := laptop.run("log", "upgrade", "--when-ready")
	if err == nil || !strings.Contains(err.Error(), "needs every admin key") {
		t.Fatalf("cut-over without bob's key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workDir(t), "cut-over.rec")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a proposal was left: %v", err)
	}
	out := laptop.mustRun("log", "upgrade", "--yes")
	mustContain(t, out, "pending")
	mustContain(t, out, "bob")
	if got := daemonLog(t, laptop).State().Schema(); got != types.SchemaNewKeys {
		t.Fatalf("raised to %v without bob's key", got)
	}
}

// The other admin keys approve the pending cut-over, and the network moves.
func TestLogUpgradeCutOverIsApprovedByTheOtherAdminKeys(t *testing.T) {
	t.Parallel()
	laptop := olderNetwork(t, types.SchemaNewKeys)
	bob, key := adminKeyOf(t, "bob")
	laptop.mustRun("admins", "add", "bob", key)
	carol, key := adminKeyOf(t, "carol")
	laptop.mustRun("admins", "add", "carol", key)
	mustContain(t, laptop.mustRun("log", "upgrade", "--yes"), "the keys' own signatures: bob, carol")
	for _, c := range []*cli{bob, carol} {
		copyTree(t, filepath.Join(c.home, "admins"), filepath.Join(laptop.home, "admins"))
	}
	laptop.mustRun("approve", "--yes", filepath.Join(workDir(t), "cut-over.rec"))
	if got := daemonLog(t, laptop).State().Schema(); got != types.SchemaMLDSA87 {
		t.Fatalf("after bob and carol approved the cut-over: %v", got)
	}
}

// A person's second key signs the cut-over too, though one key is enough for
// their vote.
func TestLogUpgradeCutOverIsApprovedByTheSameAdminsOtherKey(t *testing.T) {
	t.Parallel()
	laptop := olderNetwork(t, types.SchemaNewKeys)
	person := keyPerson(daemonLog(t, laptop).State().Admins()[0])
	desktop, key := adminKeyOf(t, person)
	mustContain(t, laptop.mustRun("admins", "add", person, key), "2 keys, 1 signing")
	mustContain(t, laptop.mustRun("log", "upgrade", "--yes"), "the key's own signature: "+person)
	copyTree(t, filepath.Join(desktop.home, "admins"), filepath.Join(laptop.home, "admins"))
	mustContain(t, laptop.mustRun("health"), "1 change waits for your vote")
	mustContain(t, laptop.mustRun("approve", "--yes", filepath.Join(workDir(t), "cut-over.rec")), "applied")
	if got := daemonLog(t, laptop).State().Schema(); got != types.SchemaMLDSA87 {
		t.Fatalf("after the other key approved the cut-over: %v", got)
	}
}

// Where this keystore's vote is not enough, --when-ready proposes nothing, so
// that a timer leaves no change behind on each run.
func TestLogUpgradeWhenReadyProposesNothing(t *testing.T) {
	t.Parallel()
	laptop := olderNetwork(t, types.SchemaNewKeys-1)
	_, bob := adminKeyOf(t, "bob")
	laptop.mustRun("admins", "add", "bob", bob)
	laptop.mustRun("admins", "quorum", "2", "--yes")
	_, err := laptop.run("log", "upgrade", "--when-ready")
	if err == nil || !strings.Contains(err.Error(), "needs votes of other admins") {
		t.Fatalf("upgrade needing bob's vote: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workDir(t), "schema-upgrade.rec")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a proposal was left: %v", err)
	}
}

func TestUnreadyReadsEveryMembersBuild(t *testing.T) {
	t.Parallel()
	c := newCLI(t)
	c.mustRun("create", "home", "--device", "laptop")
	enrollDevice(t, c, "phone")
	state := openLog(t, c).State()
	ids := map[string]types.Identity{}
	for _, n := range state.Nodes() {
		ids[n.Name] = n.Identity
	}
	laptop, phone := ids["laptop"], ids["phone"]
	cur := types.CurrentSchema
	for _, tc := range []struct {
		name string
		st   ipc.Status
		want []string
	}{
		{"both ready", ipc.Status{Derived: ipc.Derived{Builds: []ipc.Build{{Identity: laptop, Schema: cur}, {Identity: phone, Schema: cur}}}}, nil},
		{"phone older", ipc.Status{Derived: ipc.Derived{Builds: []ipc.Build{{Identity: laptop, Schema: cur}, {Identity: phone, Schema: cur - 1}}}},
			[]string{"phone (" + strconv.Itoa(int(cur-1)) + ")"}},
		{"phone unheard", ipc.Status{Derived: ipc.Derived{Builds: []ipc.Build{{Identity: laptop, Schema: cur}}}}, []string{"phone (-)"}},
		// The access policy keeps phone from Devices, not from Builds.
		{"phone apart", ipc.Status{Derived: ipc.Derived{Devices: []ipc.Device{{Identity: laptop, Build: cur}},
			Builds: []ipc.Build{{Identity: laptop, Schema: cur}, {Identity: phone, Schema: cur}}}}, nil},
		// A juistd from before Builds says it in Devices alone.
		{"an older juistd", ipc.Status{Derived: ipc.Derived{Devices: []ipc.Device{{Identity: laptop, Build: cur},
			{Identity: phone, Build: cur}}}}, nil},
	} {
		if got := unready(state, &tc.st, cur); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A lost admission redone is no longer said to be lost.
func TestLogLeavesARedoneChangeOut(t *testing.T) {
	t.Parallel()
	c := newCLI(t)
	c.mustRun("create", "home", "--no-device")
	keys, err := c.home2().adminKeyFiles()
	if err != nil || len(keys) != 1 {
		t.Fatalf("admin keys: %d, %v", len(keys), err)
	}
	sign := func(rec types.AUM, err error) types.AUM {
		t.Helper()
		if err == nil {
			err = rec.Sign(keys[0].priv)
		}
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	auth := openLog(t, c)
	nodes := []types.NodeRecord{testNode(t, "one"), testNode(t, "two")}
	b := auth.Builder()
	if err := auth.Inform(sign(b.AddNode(nodes[0], sealer())), sign(b.AddNode(nodes[1], sealer()))); err != nil {
		t.Fatal(err)
	}
	mustContain(t, c.mustRun("log"), "1 change lost to a concurrent change")
	left := nodes[0]
	if auth.State().IsMember(left.Identity) {
		left = nodes[1]
	}
	if err := auth.Inform(sign(auth.Builder().AddNode(left, sealer()))); err != nil {
		t.Fatal(err)
	}
	if out := c.mustRun("log"); strings.Contains(out, "lost to a concurrent change") {
		t.Fatalf("juist log says a redone admission is lost:\n%s", out)
	}
}

// A change says when its author wrote it, by the author's clock, and when
// juistd took it in, by its own.
func TestLogSaysWhenAChangeWasWrittenAndTakenIn(t *testing.T) {
	t.Parallel()
	laptop := newDaemonDevice(t, nil)
	laptop.mustRun("create", "home", "--device", "laptop")
	advance(t, 72*time.Hour)
	laptop.mustRun("policy", "set", "--yes", writePolicy(t, "p.conf", "pass from laptop to laptop\n"))
	written := worldOf(t).now().Format(time.DateOnly)
	taken := time.Now().Format(time.DateOnly)
	out := laptop.mustRun("log", "show", "-1")
	mustContain(t, out, "written "+written+" ", " by the author's clock\n", "taken in "+taken+" ")
	mustContain(t, laptop.mustRun("log"), ", written "+written+" ", ", taken in "+taken+" ")
}

// Below schema 28, whose builds cannot read the time of writing, a change
// carries none.
func TestAChangeBelowSchema28SaysNoTimeOfWriting(t *testing.T) {
	t.Parallel()
	laptop := olderNetwork(t, types.SchemaNewKeys)
	laptop.mustRun("policy", "set", "--yes", writePolicy(t, "p.conf", "pass from laptop to laptop\n"))
	out := laptop.mustRun("log", "show", "-1")
	if strings.Contains(out, "written ") {
		t.Errorf("a change at schema 27 says when it was written:\n%s", out)
	}
	mustContain(t, out, "taken in ")
}
