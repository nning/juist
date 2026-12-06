//go:build interop && linux

package interop

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// A side is what one VM serves the other: a target on a public address a
// hop behind it, as the internet is, since an exit node carries nothing to
// its own networks; a private subnet on it with another; and the address it
// masquerades the target's traffic to.
type side struct {
	target, nat   string
	subnet, inner string
}

var (
	fbSide = side{target: "9.9.9.9", nat: "10.99.1.1", subnet: "192.168.71.0/24", inner: "192.168.71.2"}
	lxSide = side{target: "9.9.8.9", nat: "10.99.2.1", subnet: "192.168.72.0/24", inner: "192.168.72.2"}
)

// TestLinuxAndFreeBSD is the lab on this build's packages: one network
// carries every part, and the packages are removed, leaving nothing behind.
func TestLinuxAndFreeBSD(t *testing.T) {
	t.Parallel()
	l := labShared(t)
	chrome := need(t, "JUIST_INTEROP_CHROME")
	work := pairDir(t, "lab")
	fb, lx := setUpPair(t, work, l, need(t, "JUIST_INTEROP_PKG"), need(t, "JUIST_INTEROP_DEB"), true)

	t.Run("pages", func(t *testing.T) {
		// Rendered on Linux by the freebsdman tag, as FreeBSD's binaries write them.
		fb.run(t, `zcat /usr/local/share/man/man1/juist.1.gz > /tmp/a; juist __manpage > /tmp/b; cmp /tmp/a /tmp/b
zcat /usr/local/share/man/man8/juistd.8.gz > /tmp/a; juistd __manpage > /tmp/b; cmp /tmp/a /tmp/b`)
	})
	glass, fb4, fb6, lx4, lx6 := joinPair(t, fb, lx)
	t.Run("tunnel", func(t *testing.T) {
		tunnel(t, fb, lx, fb4, fb6, lx4, lx6)
	})
	// What follows runs on a network past epoch bumps, as one in use is.
	t.Run("epoch bumps", func(t *testing.T) {
		epochBumps(t, fb, lx, fb4, lx4)
	})
	t.Run("FreeBSD serves Linux", func(t *testing.T) {
		serve(t, fb, fb, lx, fbSide, lxSide, fb4, fb6)
	})
	t.Run("Linux serves FreeBSD", func(t *testing.T) {
		serve(t, fb, lx, fb, lxSide, fbSide, lx4, lx6)
	})
	t.Run("tray", func(t *testing.T) {
		tray(t, fb, lx)
	})
	t.Run("names", func(t *testing.T) {
		names(t, fb, lx, fb4, fb6, lx6)
	})
	t.Run("ingress", func(t *testing.T) {
		ingress(t, fb, lx, fb4)
	})
	t.Run("TLS at the target", func(t *testing.T) {
		tlsAtTheTarget(t, fb, lx, work, l.pebble)
	})
	t.Run("members alone", func(t *testing.T) {
		membersAlone(t, fb, lx, work, lx4)
	})
	t.Run("service member", func(t *testing.T) {
		serviceMember(t, fb, lx)
	})
	t.Run("share", func(t *testing.T) {
		share(t, fb, lx, work)
	})
	t.Run("domain itself", func(t *testing.T) {
		domainItself(t, fb, lx)
	})
	t.Run("TCP", func(t *testing.T) {
		tcpPorts(t, fb, lx)
	})
	t.Run("HTTP/3", func(t *testing.T) {
		http3(t, fb, lx, work, chrome)
	})
	if image := os.Getenv("JUIST_INTEROP_IMAGE"); image != "" && os.Getenv("JUIST_INTEROP_DOCKER") != "" {
		t.Run("service member in a container", func(t *testing.T) {
			containerMember(t, fb, lx, image)
		})
	}
	t.Run("HTTPS alone", func(t *testing.T) {
		httpsAlone(t, fb, lx, work, fb4, lx4)
	})
	t.Run("access policy", func(t *testing.T) {
		accessPolicy(t, fb, lx, lx4)
	})
	fb.try("juist publish --stop; juist ingress serve --stop; pkill -f '[p]ebble'; pkill -f '[p]robe answer'; "+
		"pkill -f '[p]robe serve fb-web'; sysrc -x juist_serve_env juist_serve_args", time.Minute)
	t.Run("rename", func(t *testing.T) {
		rename(t, fb, lx, fb4, fb6)
	})
	// Last that needs the lab's DNS: resolved, restarted, has lost it.
	t.Run("names without resolved", func(t *testing.T) {
		withoutResolved(t, lx, "bsd", fb4, fb6)
	})
	t.Run("disable", func(t *testing.T) {
		disable(t, fb, lx, fb4, glass)
	})
	t.Run("a user per network", func(t *testing.T) {
		instanceUsers(t, fb, lx)
	})
	t.Run("removal", func(t *testing.T) {
		removal(t, fb, lx)
	})
}

// TestLinuxAndFreeBSDUpgraded is the lab beside it, on its own two VMs,
// which start on the previous release and are upgraded beside each other:
// a network of this build then carries the epoch bumps, which take minutes
// on their own, exit nodes, subnets, names and an ingress on the upgraded
// packages, which are removed as cleanly.
func TestLinuxAndFreeBSDUpgraded(t *testing.T) {
	t.Parallel()
	previous, previousPkg := os.Getenv("JUIST_INTEROP_PREVIOUS_DEB"), os.Getenv("JUIST_INTEROP_PREVIOUS_PKG")
	if previous == "" || previousPkg == "" {
		t.Skip("JUIST_INTEROP_PREVIOUS_DEB or _PKG is unset, so no device runs the previous release")
	}
	l := labShared(t)
	work := pairDir(t, "upgraded")
	fb, lx := setUpPair(t, work, l, previousPkg, previous, false)
	// A device of this build joins none of an older one's invites, whose
	// handshake has no ML-KEM: the two upgrade in "previous release".
	fb.put(t, need(t, "JUIST_INTEROP_PKG"), "/tmp/juist.pkg", 0o644)
	lx.put(t, need(t, "JUIST_INTEROP_DEB"), "/tmp/juist.deb", 0o644)
	t.Run("previous release", func(t *testing.T) {
		previousRelease(t, fb, lx)
	})
	_, fb4, fb6, lx4, lx6 := joinPair(t, fb, lx)
	t.Run("tunnel", func(t *testing.T) {
		tunnel(t, fb, lx, fb4, fb6, lx4, lx6)
	})
	t.Run("post-quantum", func(t *testing.T) {
		postQuantum(t, fb, lx, fb4, lx4)
	})
	// What the packages' upgrade enables, as their install does.
	t.Run("FreeBSD serves Linux", func(t *testing.T) {
		serve(t, fb, fb, lx, fbSide, lxSide, fb4, fb6)
	})
	t.Run("Linux serves FreeBSD", func(t *testing.T) {
		serve(t, fb, lx, fb, lxSide, fbSide, lx4, lx6)
	})
	t.Run("names", func(t *testing.T) {
		names(t, fb, lx, fb4, fb6, lx6)
	})
	t.Run("ingress", func(t *testing.T) {
		ingress(t, fb, lx, fb4)
	})
	t.Run("names without resolved", func(t *testing.T) {
		withoutResolved(t, lx, "fb", fb4, fb6)
	})
	t.Run("removal", func(t *testing.T) {
		removal(t, fb, lx)
	})
}

// The lab's parts both pairs share, made once.
type shared struct {
	disks
	work   string // the probes, for Linux and FreeBSD
	pebble string
}

var (
	sharedMu   sync.Mutex
	sharedDone *shared
)

// labShared is what both pairs need: JUIST_INTEROP_WORK made anew, the probes
// built into it, Pebble and the disks. Each test logs its longest waits.
func labShared(t *testing.T) shared {
	t.Helper()
	t.Cleanup(func() { logWaits(t) })
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if sharedDone != nil {
		return *sharedDone
	}
	work := need(t, "JUIST_INTEROP_WORK")
	os.RemoveAll(work)
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"linux", "freebsd"} {
		cmd := exec.Command(env("GO", "go"), "build", "-trimpath", "-o", filepath.Join(work, "probe-"+goos), "./probe")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("building the probe: %v\n%s", err, out)
		}
	}
	sharedDone = &shared{disks: labDisks(t), work: work, pebble: buildPebble(t)}
	return *sharedDone
}

// pairDir is a directory of JUIST_INTEROP_WORK's for a pair's disks and
// consoles.
func pairDir(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(need(t, "JUIST_INTEROP_WORK"), name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// setUpPair boots fb and lx in work, on a LAN of their own, and installs pkg
// and deb: each with its target a hop behind it and a subnet, and juistd up.
// fb's 443 is forwarded from this host where https is set.
func setUpPair(t *testing.T, work string, l shared, pkg, deb string, https bool) (fb, lx *vm) {
	t.Helper()
	fb = &vm{name: "fb", freebsd: true, lanAddr: "10.77.0.1", mac: "52:54:00:77:00:01", net: "10.0.4.0/24", dir: work, key: l.key}
	if https {
		fb.https, fb.tcpOnly = freePort(t, "both"), freePort(t, "tcp")
	}
	lx = &vm{name: "lx", lanAddr: "10.77.0.3", mac: "52:54:00:77:00:03", net: "10.0.3.0/24", dir: work, key: l.key}
	vms := []*vm{fb, lx}
	pub, err := os.ReadFile(l.key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	pa, pb := freePort(t, "udp"), freePort(t, "udp")
	fb.boot(t, l.fb, pa, pb, "")
	lx.boot(t, l.lx, pb, pa, fmt.Sprintf("http://10.0.3.2:%d/", seedServer(t, "lx", string(pub))))
	both(t, vms, func(v *vm) error {
		if err := v.up(20 * time.Minute); err != nil {
			return err
		}
		return v.multiplex(t)
	})
	t.Logf("lab: both up in %v", time.Since(start).Round(100*time.Millisecond))

	fb.put(t, pkg, "/tmp/juist-first.pkg", 0o644)
	fb.put(t, filepath.Join(l.work, "probe-freebsd"), "/tmp/probe", 0o755)
	lx.put(t, deb, "/tmp/juist-first.deb", 0o644)
	lx.put(t, filepath.Join(l.work, "probe-linux"), "/tmp/probe", 0o755)
	both(t, vms, func(v *vm) error {
		script := `set -e
hostname fb; sysrc -q hostname=fb >/dev/null
ifconfig vtnet1 inet 10.77.0.1/24 up
pkg -N >/dev/null 2>&1 || env ASSUME_ALWAYS_YES=yes pkg bootstrap -f >/dev/null
pkg add /tmp/juist-first.pkg >/dev/null
sysrc -q juistd_enable=YES >/dev/null; service juistd start >/dev/null
# On the console, which a failed run shows: whether the kernel still runs
# when ssh no longer answers, and what its network then holds.
daemon -f sh -c 'while :; do echo "watch $(date +%T) load $(sysctl -n vm.loadavg) default $(route -n get default 2>/dev/null | awk "/interface/ {print \$2}") routes $(netstat -rn | grep -c .) pf $(pfctl -sr 2>/dev/null | grep -c .) $(netstat -m | awk "NR==1 || /denied/" | tr "\n" " ") juistd $(pgrep -x juistd | wc -l)"; sleep 10; done > /dev/console 2>&1'
# the target: a VNET jail on an epair, the subnet on it, 9.9.9.9 routed to it
a=$(ifconfig epair create); b=${a%a}b
ifconfig $a inet 10.99.1.1/30 up; ifconfig $a inet 192.168.71.1/24 alias
jail -c name=tgt vnet persist path=/ host.hostname=tgt vnet.interface=$b
jexec tgt ifconfig lo0 up; jexec tgt ifconfig lo0 inet 9.9.9.9/32 alias
jexec tgt ifconfig $b inet 10.99.1.2/30 up; jexec tgt ifconfig $b inet 192.168.71.2/24 alias
route -q add -net 9.9.9.0/24 10.99.1.2
jexec tgt daemon -f /tmp/probe serve fb-target
daemon -f /tmp/probe serve fb-host`
		if !v.freebsd {
			script = `set -e
cloud-init status --wait >/dev/null || true
dev=$(ip -br link | awk '$3 == "52:54:00:77:00:03" {print $1}')
ip link set $dev up; ip addr add 10.77.0.3/24 dev $dev
# conntrack follows connections from the start, as beside firewalld or Docker
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
dpkg -i /tmp/juist-first.deb >/dev/null
systemctl is-active juistd >/dev/null
ip netns add tgt; ip link add vt0 type veth peer name vt1 netns tgt
ip addr add 10.99.2.1/30 dev vt0; ip addr add 192.168.72.1/24 dev vt0; ip link set vt0 up
ip -n tgt link set lo up; ip -n tgt addr add 9.9.8.9/32 dev lo
ip -n tgt addr add 10.99.2.2/30 dev vt1; ip -n tgt addr add 192.168.72.2/24 dev vt1; ip -n tgt link set vt1 up
ip route add 9.9.8.0/24 via 10.99.2.2
ip netns exec tgt setsid -f /tmp/probe serve lx-target >/dev/null 2>&1 < /dev/null
setsid -f /tmp/probe serve lx-host >/dev/null 2>&1 < /dev/null`
		}
		out, err := v.try(script, 15*time.Minute)
		if err != nil {
			return fmt.Errorf("%s: setting up: %v\n%s", v.name, err, out)
		}
		return nil
	})
	fb.eventually(t, "its target answers", time.Minute, "/tmp/probe get 9.9.9.9:80", has("fb-target from 10.99.1.1"))
	lx.eventually(t, "its target answers", time.Minute, "/tmp/probe get 9.9.8.9:80", has("lx-target from 10.99.2.1"))
	t.Logf("lab: set up in %v", time.Since(start).Round(100*time.Millisecond))
	return fb, lx
}

// joinPair has fb create a network and lx join it, and returns fb's
// break-glass line and the overlay addresses.
func joinPair(t *testing.T, fb, lx *vm) (glass, fb4, fb6, lx4, lx6 string) {
	t.Helper()
	t.Log("joining")
	fb.eventually(t, "juistd answers", 2*time.Minute, "juist status", func(string) bool { return true })
	lx.eventually(t, "juistd answers", 2*time.Minute, "juist status", func(string) bool { return true })
	glass = breakGlassLine.FindString(fb.run(t, "juist create interop --device fb --voucher"))
	if glass == "" {
		t.Fatal("juist create showed no break-glass line")
	}

	// The overlay addresses arrive with the join, not at once.
	addr := func(v *vm, what, script string) string {
		return strings.TrimSpace(v.eventually(t, what, time.Minute, script,
			func(out string) bool { return strings.TrimSpace(out) != "" }))
	}
	fb4 = addr(fb, "its overlay IPv4 address", `ifconfig juist0 inet | awk '/inet / {print $2; exit}'`)
	lx.run(t, "rm -f /tmp/join.paired /tmp/join.ping /tmp/join.wg; "+
		"setsid -f /tmp/probe pairwait /var/lib/juist/pairs.secret > /tmp/join.paired 2>&1 < /dev/null; "+
		"setsid -f tcpdump -n -tt -l -x -s 128 -i any 'udp port 41643 and (udp[8] = 1 or udp[8] = 2 or udp[8] = 4)' > /tmp/join.wg 2>/dev/null < /dev/null; "+
		"setsid -f sh -c 'while ! ip route get "+fb4+" 2>/dev/null | grep -q \"dev juist0\"; do sleep 0.01; done; "+
		"exec ping -D -i 0.05 -c 1200 -W 1 "+fb4+" > /tmp/join.ping 2>&1' >/dev/null 2>&1 < /dev/null")
	defer lx.try("pkill -INT -f '[p]ing -D -i 0.05'; pkill -f '[t]cpdump -n -tt -l -x -s 128'; pkill -f '[p]robe pairwait'", time.Minute)

	invite(t, fb, lx, "juist join '%s'")
	fb6 = addr(fb, "its overlay IPv6 address", `ifconfig juist0 inet6 | awk '/inet6 / && !/fe80/ {print $2; exit}'`)
	lx4 = addr(lx, "its overlay IPv4 address", `ip -4 -br addr show juist0 | awk '{print $3}' | cut -d/ -f1`)
	lx6 = addr(lx, "its overlay IPv6 address", `ip -6 -br addr show juist0 scope global | awk '{print $3}' | cut -d/ -f1`)
	t.Logf("fb %s %s, lx %s %s", fb4, fb6, lx4, lx6)

	pairedRaw := strings.TrimSpace(lx.eventually(t, "a confirmed pair key", 3*time.Minute, "cat /tmp/join.paired 2>/dev/null",
		func(out string) bool { _, err := strconv.ParseFloat(strings.TrimSpace(out), 64); return err == nil }))
	pingOut := lx.eventually(t, "the first answered ping", 3*time.Minute, "cat /tmp/join.ping 2>/dev/null", has("bytes from"))
	lx.try("pkill -INT -f '[p]ing -D -i 0.05'; pkill -f '[t]cpdump -n -tt -l -x -s 128'", time.Minute)
	pairedAt, err := strconv.ParseFloat(pairedRaw, 64)
	if err != nil {
		t.Fatalf("reading pair confirmation time %q: %v", pairedRaw, err)
	}
	echoMatch := regexp.MustCompile(`(?m)^\[([0-9.]+)\] \d+ bytes from `).FindStringSubmatch(pingOut)
	if echoMatch == nil {
		t.Fatalf("no timestamped reply in join ping:\n%s", pingOut)
	}
	firstEcho, err := strconv.ParseFloat(echoMatch[1], 64)
	if err != nil {
		t.Fatal(err)
	}
	wgOut, _ := lx.try("cat /tmp/join.wg", time.Minute)
	var hs []string
	for _, h := range wgHandshakes(wgOut) {
		hs = append(hs, h.String())
	}
	t.Logf("join: pair confirmed at %.3f, first ping reply at %.3f (+%.0f ms); handshakes: %s",
		pairedAt, firstEcho, (firstEcho-pairedAt)*1000, strings.Join(hs, " ; "))
	if firstEcho < pairedAt {
		t.Fatalf("ping reply at %.6f preceded pair key confirmation at %.6f:\n%s", firstEcho, pairedAt, pingOut)
	}
	return glass, fb4, fb6, lx4, lx6
}

// tunnel has fb and lx reach each other over both families.
func tunnel(t *testing.T, fb, lx *vm, fb4, fb6, lx4, lx6 string) {
	ok := func(string) bool { return true }
	lx.eventually(t, "reaching fb over IPv4", 3*time.Minute, "ping -c1 -W2 "+fb4, ok)
	lx.eventually(t, "reaching fb over IPv6", time.Minute, "ping -c1 -W2 "+fb6, ok)
	fb.eventually(t, "reaching lx over IPv4", time.Minute, "ping -c1 -t2 "+lx4, ok)
	fb.eventually(t, "reaching lx over IPv6", time.Minute, "timeout 5 ping6 -c1 "+lx6, ok)
	// The LAN reaches fb's overlay address no more, sent there by fb's LAN
	// address rather than the tunnel: pf keeps it to fb's device (M24).
	lx.run(t, "ip route add "+fb4+"/32 via "+fb.lanAddr+" table 77 && ip rule add to "+fb4+" lookup 77 pref 77")
	defer lx.try("ip rule del pref 77; ip route flush table 77", time.Minute)
	lx.run(t, "ping -c1 -W2 "+fb.lanAddr+" >/dev/null")
	if out, err := lx.try("ping -c3 -W2 "+fb4, time.Minute); err == nil {
		t.Errorf("lx reaches fb's overlay address by the LAN:\n%s", out)
	}
	fb.run(t, "pfctl -a juist/juist0_in -s rules | grep -q 'block drop in quick on ! juist0'")
}

// removal removes both packages, which leave no device, rule, forwarding or
// juistd.
func removal(t *testing.T, fb, lx *vm) {
	fb.run(t, "pkg delete -y juist")
	fb.run(t, `! ifconfig juist0 >/dev/null 2>&1
pfctl -s info | grep -q 'Status: Disabled'
[ "$(sysctl -n net.inet.ip.forwarding)" = 0 ]
! pgrep -x juistd`)
	lx.run(t, "dpkg --purge juist")
	lx.run(t, `! ip link show juist0 >/dev/null 2>&1
! systemctl is-active --quiet juist-ingress
getent passwd juist-ingress >/dev/null
[ "$(sysctl -n net.ipv4.ip_forward)" = 0 ]
! ip rule | grep -q -E '^5(1[89]|2[0-9])[0-9]:'
! pgrep -x juistd`)
}

// ingress has lx, granted the role, take connections on 443 for a name fb
// publishes and pass them to fb through the tunnel, while fb's operator
// agrees; fb takes nothing else from lx once it is an ingress, and a
// withdrawn name reaches nothing.
func ingress(t *testing.T, fb, lx *vm, fb4 string) {
	t.Cleanup(func() {
		if t.Failed() {
			for _, v := range []*vm{fb, lx} {
				out, _ := v.try(diagnose(v)+"; juist devices; juist publish; juist ingress", 2*time.Minute)
				t.Logf("%s:\n%s", v.name, out)
			}
			out, _ := lx.try("systemctl status juist-ingress --no-pager; journalctl -u juist-ingress --no-pager | tail -20", time.Minute)
			t.Logf("lx's ingress:\n%s", out)
			hold(t, fb, lx)
		}
	})
	ok := func(string) bool { return true }
	fb.run(t, "daemon -f /tmp/probe tls fb-tls 8443")
	lx.eventually(t, "reaching fb as a member", time.Minute, "/tmp/probe get "+fb4+":80", has("fb-host from"))
	// An ingress is no exit node and routes no subnet: what serving fb gave lx
	// goes first, and so does the probe holding lx's port 80.
	lx.run(t, "juist exit serve --stop; juist subnet serve --stop; pkill -f '[p]robe serve lx-host'; true")
	fb.run(t, `set -e
juist revoke lx exit --yes
juist subnet remove lx `+lxSide.subnet+`
juist network domain pub.example.org
juist grant lx ingress
juist publish web 8443 --on fb`)
	// Published on fb by its operator, the name is served at once.
	lx.eventually(t, "learning it is the ingress", 3*time.Minute, "juist ingress serve", has("serving 1 name on 443, 443/udp and 80"))
	lx.run(t, "systemctl is-active --quiet juist-ingress && getent passwd juist-ingress >/dev/null")
	lx.eventually(t, "being confined by fb", 2*time.Minute, "! /tmp/probe get "+fb4+":80", ok)
	// Without fb's word, lx is told no name.
	fb.run(t, "juist publish --stop")
	lx.eventually(t, "being told no name", 2*time.Minute, "juist ingress serve", has("serving 0 names on 443, 443/udp and 80"))
	lx.eventually(t, "taking the name no longer", time.Minute,
		`[ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: web.pub.example.org' http://127.0.0.1/)" = 404 ]`, ok)
	lx.run(t, "! /tmp/probe hello 127.0.0.1:443 web.pub.example.org")
	fb.run(t, "juist publish web")
	lx.eventually(t, "reaching fb's published port through itself", 2*time.Minute,
		"/tmp/probe hello 127.0.0.1:443 web.pub.example.org", has("fb-tls from"))
	lx.run(t, "juist status | grep -q 'Ingress *serving web.pub.example.org on 443, 443/udp and 80'")
	lx.run(t, "! /tmp/probe get "+fb4+":80")
	lx.run(t, `[ "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: web.pub.example.org' http://127.0.0.1/)" = "308 https://web.pub.example.org/" ]`)
	fb.run(t, "juist publish --stop web --on fb")
	lx.eventually(t, "the withdrawn name reaching nothing", 2*time.Minute,
		"! /tmp/probe hello 127.0.0.1:443 web.pub.example.org", ok)
	lx.run(t, "juist ingress serve --stop && ! systemctl is-active --quiet juist-ingress")
}

func has(want string) func(string) bool {
	return func(out string) bool { return strings.Contains(out, want) }
}

// serve has server serve client as an exit node and subnet router, admin
// granting it that, and takes it back; s is the server's side, and back the
// client's, from whose public target the client is reached.
func serve(t *testing.T, admin, server, client *vm, s, back side, addr4, addr6 string) {
	t.Cleanup(func() {
		if t.Failed() {
			for _, v := range []*vm{server, client} {
				out, _ := v.try(diagnose(v), 2*time.Minute)
				t.Logf("%s:\n%s", v.name, out)
			}
			hold(t, server, client)
		}
		client.try("juist exit off", 2*time.Minute)
		server.try("juist exit serve --stop; juist subnet serve --stop", 2*time.Minute)
	})
	admin.run(t, fmt.Sprintf("juist grant %s exit && juist subnet add %s %s", server.name, server.name, s.subnet))
	ok := func(string) bool { return true }
	server.eventually(t, "serving as exit node", 3*time.Minute, "juist exit serve", ok)
	server.eventually(t, "routing the subnet", 3*time.Minute, "juist subnet serve", ok)
	client.eventually(t, "hearing it serves", 3*time.Minute, "juist exit", has("serving"))
	// A connection from the internet older than the choice, as the ssh
	// session making it, goes on through it: made, then the choice, then
	// used again.
	inTarget := "ip netns exec tgt"
	if client.freebsd {
		inTarget = "jexec tgt"
	}
	detach := "setsid -f"
	if client.freebsd {
		detach = "/usr/sbin/daemon -f"
	}
	client.run(t, fmt.Sprintf("rm -f /tmp/hold.out; %s %s sh -c '/tmp/probe hold %s:80 %s 40 > /tmp/hold.out 2>&1' "+
		">/dev/null 2>&1 < /dev/null", inTarget, detach, back.nat, back.target))
	client.eventually(t, "holding a connection from the internet", time.Minute, "cat /tmp/hold.out", has("held"))
	client.run(t, "juist exit use "+server.name)
	// Detached, or the command would have waited the connection out.
	if out := strings.TrimSpace(client.run(t, "cat /tmp/hold.out")); out != "held" {
		t.Fatalf("the connection older than the choice was done before it: %s", out)
	}

	name := server.name + "-target from "
	client.eventually(t, "reaching the internet through it", 2*time.Minute,
		"/tmp/probe get "+s.target+":80", has(name+s.nat))
	client.eventually(t, "reaching the subnet through it", 2*time.Minute,
		"/tmp/probe get "+s.inner+":80", has(name))
	client.eventually(t, "its DNS answered on 53", 2*time.Minute, "/tmp/probe dns "+addr4, ok)
	// resolved asks juistd's own resolver on juist0 for every name, which
	// asks the exit node; so does FreeBSD's resolv.conf, for the names'
	// sake, and juistd says it does.
	route, dns := "ip route get "+s.target, "resolvectl domain juist0"
	through := func(out string) bool { return strings.Contains(out, "~.") }
	if client.freebsd {
		route, dns = "route -n get "+s.target, "juist status"
		through = func(out string) bool { return strings.Contains(out, ", DNS too") }
	}
	client.eventually(t, "routing the internet into the tunnel", time.Minute, route, has("juist0"))

	client.eventually(t, "keeping the connection older than the choice", 2*time.Minute, "cat /tmp/hold.out",
		has("again"))

	// Reached from the internet, the client answers the way it was reached;
	// isolated, through the exit node, where the answer is lost.
	reach := fmt.Sprintf("%s /tmp/probe get %s:80 %s", inTarget, back.nat, back.target)
	client.eventually(t, "answering what the internet asks", time.Minute, reach,
		has(client.name+"-host from "+back.target))
	client.run(t, "juist exit use "+server.name+" --isolate")
	if out, err := client.try(reach, time.Minute); err == nil {
		t.Errorf("%s: isolated, answered the internet the way it was reached:\n%s", client.name, out)
	}
	client.run(t, "juist exit use "+server.name)
	client.eventually(t, "answering again, not isolated", time.Minute, reach, has(client.name+"-host from "+back.target))
	client.eventually(t, "resolving through it", time.Minute, dns, through)

	if !client.freebsd {
		// Debian's cloud image has resolv.conf list every link's servers,
		// which leaks; resolved's stub, as the hint says, does not.
		client.eventually(t, "hinting at resolved's stub", time.Minute, "juist health 2>&1", has("stub-resolv.conf"))
		client.run(t, "ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf")
		client.eventually(t, "its DNS through the exit node, unwarned", 3*time.Minute, "juist health 2>&1",
			func(out string) bool { return !strings.Contains(out, "warning: DNS") })
	}
	client.run(t, "juist exit off")
	client.eventually(t, "resolving as before", time.Minute, dns, func(out string) bool { return !through(out) })
}

// names has lx, whose resolved routes domains, resolve fb by its name, fb's
// addresses by that name, and a public name the network points at fb to fb,
// once agreed and while fb is reachable, without asking the public resolver
// for it; fb, whose resolvconf asks juistd alone, resolves lx by its name.
// The public resolver is lx's target, for lab.example.
func names(t *testing.T, fb, lx *vm, fb4, fb6, lx6 string) {
	t.Cleanup(func() {
		if t.Failed() {
			for _, v := range []*vm{fb, lx} {
				out, _ := v.try(diagnose(v)+"; cat /tmp/dns.log 2>/dev/null | tail -20", 2*time.Minute)
				t.Logf("%s:\n%s", v.name, out)
			}
			hold(t, fb, lx)
		}
		fb.try("service juistd start", 2*time.Minute)
	})
	lx.run(t, `ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
ip netns exec tgt setsid -f /tmp/probe resolve 10.99.2.2 /tmp/dns.log >/dev/null 2>&1 < /dev/null
resolvectl dns vt0 10.99.2.2; resolvectl domain vt0 '~lab.example'`)
	lx.eventually(t, "resolving fb by its name", 2*time.Minute, "getent ahosts fb.interop.juist", func(out string) bool {
		return strings.Contains(out, fb4) && strings.Contains(out, fb6)
	})
	lx.eventually(t, "resolving fb by its name alone", time.Minute, "getent hosts fb", has(fb6))
	for _, a := range []string{fb4, fb6} {
		lx.eventually(t, "naming fb by "+a, time.Minute, "getent hosts "+a, has("fb.interop.juist"))
	}
	mustHave(t, lx.run(t, "juist status"), "Names", "interop.juist")
	fb.eventually(t, "resolving lx by its name", 2*time.Minute, "getent hosts lx.interop.juist", has(lx6))
	fb.eventually(t, "resolving lx by its name alone", time.Minute, "getent hosts lx", has(lx6))
	mustHave(t, fb.run(t, "cat /etc/resolv.conf"), "search interop.juist")
	if out := fb.run(t, "juist health"); strings.Contains(out, "not resolved") {
		t.Errorf("fb resolves no names:\n%s", out)
	}

	public := "203.0.113.7"
	fb.run(t, "juist names add fb svc.lab.example")
	lx.eventually(t, "hearing of the public name", 2*time.Minute, "juist health", has("1 public name, off on this device"))
	lx.eventually(t, "not agreed, resolving it publicly", time.Minute, "getent ahosts svc.lab.example", has(public))
	if !slices.Contains(strings.Split(lx.run(t, "cat /tmp/dns.log"), "\n"), "A svc.lab.example.") {
		t.Error("not agreed, the public resolver was not asked for the name")
	}

	mustHave(t, lx.run(t, "juist names on"), "public names on: svc.lab.example at fb")
	lx.eventually(t, "resolving it to fb", 2*time.Minute, "getent ahosts svc.lab.example", func(out string) bool {
		return strings.Contains(out, fb4) && strings.Contains(out, fb6) && !strings.Contains(out, public)
	})
	lx.run(t, "resolvectl flush-caches; : > /tmp/dns.log")
	lx.eventually(t, "reaching it through the tunnel", time.Minute, "/tmp/probe get svc.lab.example:80", has("fb-host from "))
	mustHave(t, lx.run(t, "ip route get "+strings.TrimSpace(lx.run(t, "getent ahostsv4 svc.lab.example | awk 'NR==1 {print $1}'"))), "juist0")
	lx.run(t, "getent ahosts other.lab.example | grep -q "+public+"; resolvectl query --cache=no -t HTTPS svc.lab.example || true")
	log := lx.run(t, "cat /tmp/dns.log")
	asked := strings.Split(log, "\n")
	for _, typ := range []string{"A", "AAAA", "HTTPS"} {
		if slices.Contains(asked, typ+" svc.lab.example.") {
			t.Errorf("the public resolver was asked %s svc.lab.example:\n%s", typ, log)
		}
	}
	if !slices.Contains(asked, "A other.lab.example.") {
		t.Errorf("the public resolver was not asked for the name beside it:\n%s", log)
	}

	fb.run(t, "service juistd stop")
	lx.eventually(t, "fb gone, resolving it publicly", 4*time.Minute,
		"resolvectl flush-caches; getent ahosts svc.lab.example", has(public))
	mustHave(t, lx.run(t, "juist names"), "svc.lab.example", "fb")
	mustHave(t, lx.run(t, "juist health"), "svc.lab.example resolved publicly: fb is not reachable")
	fb.run(t, "service juistd start")
	lx.eventually(t, "fb back, resolving it to fb", 4*time.Minute,
		"resolvectl flush-caches; getent ahosts svc.lab.example", has(fb4))

	fb.run(t, "juist names remove fb svc.lab.example")
	lx.eventually(t, "withdrawn, resolving it publicly", 3*time.Minute,
		"resolvectl flush-caches; getent ahosts svc.lab.example", has(public))
	lx.run(t, "juist names off")
}

// withoutResolved has lx, its resolved stopped and resolv.conf a file of its
// own, resolve the device fb is by its name through juistd, which resolv.sh
// hands resolv.conf for as long as it runs, and every other name from lx's
// own resolver, the lab's target; stopped, resolv.conf is lx's own again.
func withoutResolved(t *testing.T, lx *vm, device, fb4, fb6 string) {
	const own = "nameserver 10.99.2.2\nsearch lab.example\n"
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := lx.try(diagnose(lx)+"; ls -l /etc/resolv.conf /run/juist; cat /run/juist/resolv.conf; nft list table ip6 juist0dns",
				2*time.Minute)
			t.Logf("lx:\n%s", out)
			hold(t, lx)
		}
		lx.try(`systemctl stop juistd; systemctl unmask --runtime systemd-resolved
ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf; systemctl start systemd-resolved
resolvectl dns vt0 10.99.2.2; resolvectl domain vt0 '~lab.example'; systemctl start juistd`, 2*time.Minute)
	})
	// One after the other, and masked: juistd stopping gives resolved its
	// DNS back over D-Bus, which would start resolved again.
	lx.run(t, `systemctl stop juistd; systemctl mask --runtime --now systemd-resolved
rm -f /etc/resolv.conf; printf '`+own+`' > /etc/resolv.conf; systemctl start juistd`)
	mustHave(t, lx.run(t, "systemctl is-active systemd-resolved || true; readlink /etc/resolv.conf || true; cat /etc/resolv.pre-juist.conf || true"),
		"/run/juist/resolv.conf", "10.99.2.2")
	name := device + ".interop.juist"
	lx.eventually(t, "resolving fb by its name without resolved", 2*time.Minute, "getent ahosts "+name,
		func(out string) bool { return strings.Contains(out, fb4) && strings.Contains(out, fb6) })
	lx.eventually(t, "resolving fb by its name alone without resolved", time.Minute, "getent hosts "+device, has(fb6))
	mustHave(t, lx.run(t, "cat /etc/resolv.conf"), "search interop.juist lab.example")
	lx.eventually(t, "resolving other names from its own resolver", time.Minute, "getent ahosts other.lab.example",
		has("203.0.113.7"))
	if out := lx.run(t, "juist health"); strings.Contains(out, "not resolved") {
		t.Errorf("lx resolves no names:\n%s", out)
	}

	// Turned off, juistd gives the host's DNS back at once, and resolv.sh
	// resolv.conf at the next start; on again, both take it again.
	mustHave(t, lx.run(t, "juist set --dns=false"), "dns off")
	lx.eventually(t, "not resolving fb by its name with DNS off", time.Minute, "getent ahosts "+name+" || true",
		func(out string) bool { return !strings.Contains(out, fb4) })
	lx.eventually(t, "resolving other names with DNS off", time.Minute, "getent ahosts other.lab.example", has("203.0.113.7"))
	mustHave(t, lx.run(t, "juist status"), "(DNS off)")
	mustHave(t, lx.run(t, "juist health"), "DNS is off on this device")
	lx.run(t, "systemctl restart juistd")
	if out := lx.run(t, "test -f /etc/resolv.conf && ! test -L /etc/resolv.conf && cat /etc/resolv.conf"); strings.TrimSpace(out) != strings.TrimSpace(own) {
		t.Errorf("restarted with DNS off, resolv.conf reads %q", out)
	}
	lx.eventually(t, "juistd answering after the restart", time.Minute, "juist status", has("Names"))
	mustHave(t, lx.run(t, "juist set --dns"), "dns on")
	lx.run(t, "systemctl restart juistd")
	mustHave(t, lx.run(t, "readlink /etc/resolv.conf || true"), "/run/juist/resolv.conf")
	lx.eventually(t, "resolving fb by its name with DNS on again", 2*time.Minute, "getent ahosts "+name, has(fb4))

	lx.run(t, "systemctl stop juistd")
	if out := lx.run(t, "test -f /etc/resolv.conf && ! test -L /etc/resolv.conf && cat /etc/resolv.conf"); strings.TrimSpace(out) != strings.TrimSpace(own) {
		t.Errorf("stopped, resolv.conf reads %q", out)
	}
}

func mustHave(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Fatalf("output lacks %q:\n%s", w, out)
		}
	}
}

// diagnose is what says why v did not carry or reach what it should.
func diagnose(v *vm) string {
	if v.freebsd {
		return `juist status; juist health; netstat -rn | head -40; for a in $(pfctl -a juist -s Anchors 2>/dev/null); do
echo "== $a"; pfctl -a $a -s nat; pfctl -a $a -s rules; done; pfctl -s info | head -2
sysctl net.inet.ip.forwarding; cat /etc/resolv.conf; tail -30 /var/log/juistd.log`
	}
	return `juist status; juist health; ip rule; ip route show table all | grep -v -e '^local' -e '^broadcast' -e '^multicast' | head -40
sysctl net.ipv4.ip_forward; iptables-save | head -60; resolvectl status juist0; journalctl -u juistd -n 30 --no-pager
nft list ruleset | grep -A12 -E '^table .* juist' | grep -E '^table|chain|dport 53|redirect' | head -30; ss -lnup | grep -E 'juistd|:53 '`
}

// hold keeps the VMs up after a failure while JUIST_INTEROP_HOLD names a
// file that exists, for a look by hand.
func hold(t *testing.T, vms ...*vm) {
	f := os.Getenv("JUIST_INTEROP_HOLD")
	if f == "" {
		return
	}
	os.WriteFile(f, nil, 0o644)
	for _, v := range vms {
		t.Logf("held: ssh -i %s -p %d root@127.0.0.1  # %s", v.key, v.ssh, v.name)
	}
	t.Logf("held until %s is removed", f)
	for {
		if _, err := os.Stat(f); err != nil {
			return
		}
		time.Sleep(5 * time.Second)
	}
}

// invite has inviter invite a device and joiner run join, a command with %s
// for the link, until the invite ends.
func invite(t *testing.T, inviter, joiner *vm, join string) { inviteAs(t, inviter, joiner, "", join) }

// inviteAs is invite with env before the inviter's command.
func inviteAs(t *testing.T, inviter, joiner *vm, env, join string) {
	t.Helper()
	link := make(chan string, 1)
	invited := make(chan error, 1)
	go func() {
		cmd := exec.Command("ssh", inviter.sshArgs(env+"juist invite --yes --no-dht --expires 15m")...)
		stdout, _ := cmd.StdoutPipe()
		cmd.Stderr = cmd.Stdout
		if err := cmd.Start(); err != nil {
			invited <- err
			return
		}
		var all strings.Builder
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			all.WriteString(sc.Text() + "\n")
			if m := regexp.MustCompile(`juist:[^\s']+`).FindString(sc.Text()); m != "" {
				select {
				case link <- m:
				default:
				}
			}
		}
		if err := cmd.Wait(); err != nil {
			invited <- fmt.Errorf("invite: %v\n%s", err, all.String())
			return
		}
		invited <- nil
	}()
	select {
	case l := <-link:
		joiner.run(t, fmt.Sprintf(join, l))
	case err := <-invited:
		t.Fatalf("the invite ended with no link: %v", err)
	case <-time.After(5 * time.Minute):
		t.Fatal("the invite printed no link")
	}
	select {
	case err := <-invited:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Minute):
		t.Fatal("the invite did not end")
	}
}
