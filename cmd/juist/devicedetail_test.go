package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nning/juist/ipc"
	"github.com/nning/juist/types"
)

func TestDevicesShowsOneDevice(t *testing.T) {
	t.Parallel()
	laptop := newDaemonDevice(t, nil)
	laptop.mustRun("create", "home", "--device", "laptop")
	phone := newDaemonDevice(t, nil)
	inv := laptop.start("invite", "--no-lan", "--port", "0", "--yes")
	link := inv.waitFor(t, linkRE)[1]
	phone.mustRun("join", link, "--name", "phone")
	if out, err := inv.wait(t); err != nil {
		t.Fatalf("invite: %v\n%s", err, out)
	}

	// The schema is phone's announcement's, which laptop hears in a moment.
	var out string
	eventually(t, "laptop to hear phone", func() bool {
		out = laptop.mustRun("devices", "phone")
		return strings.Contains(out, "Schema        28")
	})
	mustContain(t, out, "phone\n", "Addresses     198.18.4.2", "Reached", "Last heard", "juist ",
		"Schema        28", "Signing       ML-DSA-87", "Recipient     MLKEM1024-P384",
		"Group key     MLKEM1024-P384/HKDF-SHA256/ChaCha20-Poly1305", "Pair key", "Roles")
	self := laptop.mustRun("devices", "laptop")
	mustContain(t, self, "laptop (this device)", "juist         "+version(), "Signing       ML-DSA-87")
	for _, l := range []string{"Reached", "Last heard", "Pair key"} {
		if strings.Contains(self, l) {
			t.Errorf("this device is shown with %q:\n%s", l, self)
		}
	}
	if _, err := laptop.run("devices", "tablet"); err == nil {
		t.Error("a device not in the network is shown")
	}
	if _, err := laptop.run("devices", "--keys", "phone"); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Errorf("--keys with a device: %v", err)
	}
	// A device juistd has never had a tunnel to is unknown, not left out.
	inv = laptop.start("invite", "--no-lan", "--port", "0", "--yes")
	newCLI(t).mustRun("join", inv.waitFor(t, linkRE)[1], "--name", "tablet")
	if out, err := inv.wait(t); err != nil {
		t.Fatalf("invite: %v\n%s", err, out)
	}
	mustContain(t, laptop.mustRun("devices", "tablet"), "Last heard    unknown", "juist         unknown", "Pair key      unknown")
	// The list stays as it was.
	mustContain(t, laptop.mustRun("devices"), "NAME", "laptop (this device)", "phone")
}

func TestAPairKeySaysWhatMadeIt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		d    ipc.DeviceDetail
		want string
	}{
		{ipc.DeviceDetail{}, "unknown"},
		{ipc.DeviceDetail{Installed: true}, "none"},
		{ipc.DeviceDetail{Installed: true, Group: true}, "none, the group key"},
		{ipc.DeviceDetail{Installed: true, Pair: 4, KEMs: true}, "generation 4, of ML-KEM-1024, FrodoKEM-976 and MLKEM1024-P384"},
		{ipc.DeviceDetail{Installed: true, Pair: 3, Ephemeral: true}, "generation 3, of ML-KEM-768 to a key drawn for it"},
		{ipc.DeviceDetail{Installed: true, Pair: 2}, "generation 2, of ML-KEM-768"},
	} {
		if got := pairKey(&tc.d); got != tc.want {
			t.Errorf("%+v reads %q, want %q", tc.d, got, tc.want)
		}
	}
	now := time.Date(2026, 12, 14, 16, 6, 0, 0, time.Local)
	if got := lastHeard(now.Add(-4*time.Minute).Unix(), now); got != "2026-12-14 16:02 (4m ago)" {
		t.Errorf("last heard 4 minutes ago reads %q", got)
	}
	if got := juistOf(&ipc.DeviceDetail{Version: "v0.38.0", Platform: "linux/arm64"}); got != "v0.38.0, linux/arm64" {
		t.Errorf("a version said reads %q", got)
	}
	if signingAt(types.SchemaNewKeys) != "ML-DSA-44" || signingAt(types.SchemaMLDSA87) != "ML-DSA-87" {
		t.Error("the signing scheme does not follow the cut-over")
	}
}

// A removed device shows none of the old network's devices, one alone
// neither.
func TestARemovedDeviceShowsNoDevice(t *testing.T) {
	t.Parallel()
	admin := newCLI(t)
	admin.mustRun("create", "home", "--device", "laptop")
	phone := enrollDevice(t, admin, "phone")
	admin.mustRun("remove", "phone", "--yes")
	if err := os.RemoveAll(filepath.Join(phone.home, logDir)); err != nil {
		t.Fatal(err)
	}
	copyTree(t, filepath.Join(admin.home, logDir), filepath.Join(phone.home, logDir))
	out := phone.mustRun("devices", "laptop")
	mustContain(t, out, "not in", "juist reset")
	if strings.Contains(out, "Addresses") {
		t.Errorf("a removed device showed the old network's device:\n%s", out)
	}
}
