package packaging

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const slhdsaData = "testdata/slhdsa"

func perlPath(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("perl")
	if err != nil {
		t.Fatal("perl, which slhdsa-verify needs:", err)
	}
	return p
}

// slhdsaVerify runs packaging/slhdsa-verify KEY SIG FILE.
func slhdsaVerify(t *testing.T, key, sig, file string) (string, int) {
	t.Helper()
	out, err := exec.Command(perlPath(t), "slhdsa-verify", key, sig, file).CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		return string(out), ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), 0
}

func writeFile(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// The verifier decides NIST's ACVP vectors for SLH-DSA-SHA2-256s as NIST
// does, given M' as FIPS 205 encodes it.
func TestSLHDSAVerifierDecidesACVPVectors(t *testing.T) {
	f, err := os.Open(filepath.Join(slhdsaData, "acvp.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct {
			TcID   int    `json:"tcId"`
			PK     string `json:"pk"`
			MPrime string `json:"mprime"`
			Sig    string `json:"sig"`
			Pass   bool   `json:"pass"`
		}
	}
	if err := json.NewDecoder(z).Decode(&v); err != nil {
		t.Fatal(err)
	}
	passing := 0
	for _, c := range v.Cases {
		dir := t.TempDir()
		for name, h := range map[string]string{"pk": c.PK, "mp": c.MPrime, "sig": c.Sig} {
			b, err := hex.DecodeString(h)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, dir, name, b)
		}
		cmd := exec.Command(perlPath(t), "-e", `require "./slhdsa-verify";
sub rd { open(my $f, '<:raw', $_[0]) or die; local $/; my $b = <$f>; defined $b ? $b : '' }
exit(verify(rd("$ARGV[0]/pk"), rd("$ARGV[0]/mp"), rd("$ARGV[0]/sig")) ? 0 : 3)`, dir)
		out, err := cmd.CombinedOutput()
		got := err == nil
		if ee, ok := err.(*exec.ExitError); err != nil && (!ok || ee.ExitCode() != 3) {
			t.Fatalf("tcId %d: %v\n%s", c.TcID, err, out)
		}
		if got != c.Pass {
			t.Errorf("tcId %d: verified %v, NIST says %v", c.TcID, got, c.Pass)
		}
		if c.Pass {
			passing++
		}
	}
	if passing == 0 || passing == len(v.Cases) {
		t.Errorf("%d of %d vectors pass; want both kinds", passing, len(v.Cases))
	}
}

// Signatures by circl, which tools/releasesig signs with, and by OpenSSL 3.5
// verify.
func TestSLHDSAVerifierTakesCirclAndOpenSSL(t *testing.T) {
	for _, c := range [][3]string{
		{"circl.pem", "release/SHA256SUMS.slhdsa", "release/SHA256SUMS"},
		{"openssl.pem", "openssl.sig", "openssl.msg"},
	} {
		out, code := slhdsaVerify(t, filepath.Join(slhdsaData, c[0]), filepath.Join(slhdsaData, c[1]), filepath.Join(slhdsaData, c[2]))
		if code != 0 || out != "good SLH-DSA signature\n" {
			t.Errorf("%s: exit %d: %s", c[0], code, out)
		}
	}
}

// A key with CRLF line ends or a blank line after it, as an editor or
// Windows's git may leave it, is the same key.
func TestSLHDSAVerifierTakesTheKeyWithOtherLineEnds(t *testing.T) {
	pem := mustRead(t, filepath.Join(slhdsaData, "circl.pem"))
	dir := t.TempDir()
	for name, key := range map[string]string{"crlf": strings.ReplaceAll(pem, "\n", "\r\n"), "blank": pem + "\n"} {
		out, code := slhdsaVerify(t, writeFile(t, dir, name, []byte(key)),
			filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"), filepath.Join(slhdsaData, "release/SHA256SUMS"))
		if code != 0 {
			t.Errorf("%s: exit %d: %s", name, code, out)
		}
	}
}

// Any part of a signature altered, a signature cut or extended, another key
// or another message, and the verifier refuses.
func TestSLHDSAVerifierRefusesWhatIsNotTheSignature(t *testing.T) {
	key := filepath.Join(slhdsaData, "circl.pem")
	msgPath := filepath.Join(slhdsaData, "release/SHA256SUMS")
	sig, err := os.ReadFile(filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := os.ReadFile(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	const n, fors, xmss = 32, 22 * 15 * 32, (67 + 8) * 32
	flip := func(off int) []byte {
		b := bytes.Clone(sig)
		b[off] ^= 1
		return b
	}
	dir := t.TempDir()
	for name, c := range map[string]struct {
		key, sig, msg string
	}{
		"randomizer":            {key, writeFile(t, dir, "r", flip(0)), msgPath},
		"FORS secret":           {key, writeFile(t, dir, "fs", flip(n)), msgPath},
		"FORS path":             {key, writeFile(t, dir, "fp", flip(n+fors-1)), msgPath},
		"first WOTS chain":      {key, writeFile(t, dir, "w0", flip(n+fors)), msgPath},
		"first XMSS path":       {key, writeFile(t, dir, "x0", flip(n+fors+xmss-1)), msgPath},
		"top layer":             {key, writeFile(t, dir, "x7", flip(n+fors+7*xmss)), msgPath},
		"last byte":             {key, writeFile(t, dir, "l", flip(len(sig)-1)), msgPath},
		"cut":                   {key, writeFile(t, dir, "c", sig[:len(sig)-1]), msgPath},
		"extended":              {key, writeFile(t, dir, "e", append(bytes.Clone(sig), 0)), msgPath},
		"empty":                 {key, writeFile(t, dir, "z", nil), msgPath},
		"missing":               {key, filepath.Join(dir, "none"), msgPath},
		"another key":           {filepath.Join(slhdsaData, "openssl.pem"), filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"), msgPath},
		"another message":       {key, filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"), writeFile(t, dir, "m", append(bytes.Clone(msg), '\n'))},
		"no key":                {writeFile(t, dir, "k", []byte("ssh-ed25519 AAAA\n")), filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"), msgPath},
		"an ML-DSA-looking key": {writeFile(t, dir, "k2", []byte(strings.Replace(mustRead(t, key), "MFAwCwYJYIZIAWUDBAMY", "MFAwCwYJYIZIAWUDBAMT", 1))), filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"), msgPath},
		"data after padding":    {writeFile(t, dir, "k3", []byte(strings.Replace(mustRead(t, key), "==\n", "==AAAA\n", 1))), filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"), msgPath},
		"a directory to check":  {key, filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"), dir},
	} {
		out, code := slhdsaVerify(t, c.key, c.sig, c.msg)
		if code != 1 || !strings.HasPrefix(out, "slhdsa-verify: ") {
			t.Errorf("%s: exit %d: %s", name, code, out)
		}
	}
	if out, _ := slhdsaVerify(t, key, filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"), dir); !strings.Contains(out, "cannot read") {
		t.Errorf("a directory to check: %s", out)
	}
	if out, _ := slhdsaVerify(t, filepath.Join(dir, "k"), filepath.Join(slhdsaData, "release/SHA256SUMS.slhdsa"), msgPath); out != "slhdsa-verify: "+filepath.Join(dir, "k")+" is not an SLH-DSA-SHA2-256s public key\n" {
		t.Errorf("no key: %s", out)
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// install.sh carries packaging/slhdsa-verify and the key
// packaging/release-slhdsa.pem as they are.
func TestInstallScriptCarriesTheSLHDSAVerifier(t *testing.T) {
	script := mustRead(t, "install.sh")
	if !strings.Contains(script, "\tcat <<'SLHDSA_VERIFY'\n"+mustRead(t, "slhdsa-verify")+"SLHDSA_VERIFY\n") {
		t.Error("install.sh's verifier is not slhdsa-verify")
	}
	if !strings.Contains(script, "slhdsa_key='"+strings.TrimSpace(mustRead(t, "release-slhdsa.pem"))+"'\n") {
		t.Error("install.sh's SLH-DSA key is not release-slhdsa.pem")
	}
}

// macInstall runs install.sh as on a Mac against the release in srv, with
// the tools in tools on PATH, ssh-keygen exiting with keygen, and the test
// key as the SLH-DSA release key.
func macInstall(t *testing.T, srv string, tools []string, keygen int, env ...string) (string, error) {
	t.Helper()
	bin := t.TempDir()
	for _, name := range tools {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"uname":      `[ "${1:-}" = -m ] && echo arm64 || echo Darwin`,
		"sysctl":     "echo 1",
		"id":         "echo 0",
		"curl":       `for a; do :; done; f=${a##*/}; [ -f "` + srv + `/$f" ] || exit 22; while [ "$1" != -o ]; do shift; done; cat "` + srv + `/$f" >"$2"`,
		"ssh-keygen": fmt.Sprintf("exit %d", keygen),
		"shasum":     `[ "$1 $2 $3 $4" = "-a 256 -c -s" ] && sha256sum --status -c -`,
	} {
		writeFile(t, bin, name, []byte("#!/bin/sh\n"+body+"\n"))
		if err := os.Chmod(filepath.Join(bin, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := strings.Replace(mustRead(t, "install.sh"), strings.TrimSpace(mustRead(t, "release-slhdsa.pem")),
		strings.TrimSpace(mustRead(t, filepath.Join(slhdsaData, "circl.pem"))), 1)
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = append([]string{"PATH=" + bin, "JUIST_RELEASE=https://example.org/r", "TMPDIR=" + t.TempDir()}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

var macTools = []string{"sh", "cat", "mktemp", "rm", "mkdir", "tar", "gzip", "grep", "sha256sum"}

// A Mac installs a release only where both signatures and its tarball's sum
// verify, and stops where SHA256SUMS.slhdsa is missing or wrong, or no perl
// can check it.
func TestInstallScriptChecksTheSLHDSASignature(t *testing.T) {
	release := filepath.Join(slhdsaData, "release")
	withPerl := append([]string{"perl"}, macTools...)
	kit := []byte(mustRead(t, filepath.Join(release, "juist-macos-arm64.tar.gz")))
	srv := func(t *testing.T, sig, tarball []byte) string {
		dir := t.TempDir()
		writeFile(t, dir, "juist-macos-arm64.tar.gz", tarball)
		writeFile(t, dir, "SHA256SUMS", []byte(mustRead(t, filepath.Join(release, "SHA256SUMS"))))
		writeFile(t, dir, "SHA256SUMS.sig", []byte("sig"))
		if sig != nil {
			writeFile(t, dir, "SHA256SUMS.slhdsa", sig)
		}
		return dir
	}
	good := []byte(mustRead(t, filepath.Join(release, "SHA256SUMS.slhdsa")))

	out, err := macInstall(t, srv(t, good, kit), withPerl, 0)
	if err != nil || !strings.Contains(out, "setup.sh install") || !strings.Contains(out, "juist installed from https://example.org/r") {
		t.Errorf("a release signed both ways: %v\n%s", err, out)
	}
	notSLHDSA := "juist: https://example.org/r/SHA256SUMS is not signed by juist's SLH-DSA release key"
	for name, c := range map[string]struct {
		sig, tarball []byte
		tools        []string
		keygen       int
		want         string
		env          []string
	}{
		"missing":         {nil, kit, withPerl, 0, "juist: cannot download https://example.org/r/SHA256SUMS.slhdsa", nil},
		"by another":      {[]byte(mustRead(t, filepath.Join(slhdsaData, "openssl.sig"))), kit, withPerl, 0, notSLHDSA, nil},
		"cut":             {good[:len(good)-1], kit, withPerl, 0, notSLHDSA, nil},
		"empty":           {[]byte{}, kit, withPerl, 0, notSLHDSA, nil},
		"no perl":         {good, kit, macTools, 0, "juist: no perl to check the release with", nil},
		"ssh-ed25519 bad": {good, kit, withPerl, 1, "juist: https://example.org/r/SHA256SUMS is not signed by juist's release key", nil},
		"another tarball": {good, append(bytes.Clone(kit), 0), withPerl, 0, "juist: https://example.org/r/juist-macos-arm64.tar.gz is not the one SHA256SUMS names", nil},
		"a broken perl":   {good, kit, withPerl, 0, "juist: perl cannot check the SLH-DSA signature", []string{"PERL5OPT=-MNoSuchModule"}},
	} {
		out, err := macInstall(t, srv(t, c.sig, c.tarball), c.tools, c.keygen, c.env...)
		if err == nil || !strings.Contains(out, c.want) || strings.Contains(out, "setup.sh") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

// install.sh is a file of the release, so that SHA256SUMS lists it: make
// release-files copies it and release-ci compares CI's with its own.
func TestTheReleaseCarriesTheInstallScript(t *testing.T) {
	mk := mustRead(t, "../Makefile")
	recipe := func(target string) string {
		_, r, ok := strings.Cut(mk, "\n"+target+":")
		if !ok {
			t.Fatalf("the Makefile has no target %s", target)
		}
		r, _, _ = strings.Cut(r, "\n\n")
		return r
	}
	files := recipe("release-files")
	if !strings.Contains(files, "cp packaging/install.sh $(RELEASE_DIR)/install.sh") {
		t.Error("make release-files does not copy install.sh")
	}
	ci := recipe("release-ci")
	if !strings.Contains(ci, "juist-macos-amd64.tar.gz install.sh; do") {
		t.Error("make release-ci does not compare CI's install.sh")
	}
}

// The Android app's library is bound outside the repository's module, which
// Go stamps "(devel)", so make android-core stamps the version juistd says;
// -X names a variable that is gone without a word.
func TestTheAndroidLibrarySaysItsVersion(t *testing.T) {
	mk := mustRead(t, "../Makefile")
	_, recipe, _ := strings.Cut(mk, "\nandroid-core:")
	recipe, _, _ = strings.Cut(recipe, "\n\n")
	if !strings.Contains(recipe, "-X github.com/nning/juist/daemon.stampedVersion=$$(sh packaging/version.sh go)") {
		t.Error("make android-core does not stamp juistd's version")
	}
	if !strings.Contains(mustRead(t, "../daemon/seen.go"), "\nvar stampedVersion string\n") {
		t.Error("daemon has no stampedVersion for make android-core to set")
	}
}
