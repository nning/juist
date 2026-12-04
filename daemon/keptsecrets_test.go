package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nning/juist/internal/statedir"
)

// keptSecrets loads the pair store and the keyring a daemon keeps in home.
func keptSecrets(home string) (pairsErr, keyringErr error) {
	_, pairsErr = loadPairStore(statedir.PairsPath(home), func(string, ...any) {})
	d := &Daemon{keyringPath: statedir.KeyringPath(home), logf: func(string, ...any) {}}
	_, keyringErr = d.loadKeyring()
	return pairsErr, keyringErr
}

// A file of kept secrets that is there but cannot be read is not taken as
// absent, which the first save would make so.
func TestUnreadableKeptSecretsStopTheStart(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{statedir.PairsFile, statedir.KeyringFile} {
		if err := os.Mkdir(filepath.Join(home, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pairsErr, keyringErr := keptSecrets(home)
	if pairsErr == nil || keyringErr == nil {
		t.Fatalf("unreadable kept secrets read as absent: pairs %v, keyring %v", pairsErr, keyringErr)
	}
}

// Kept secrets others may read are refused, as node.keys is.
func TestKeptSecretsOthersMayReadAreRefused(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{statedir.PairsFile, statedir.KeyringFile} {
		if err := os.WriteFile(filepath.Join(home, name), []byte("# kept\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pairsErr, keyringErr := keptSecrets(home)
	for _, err := range []error{pairsErr, keyringErr} {
		if err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("kept secrets at mode 644 were read: pairs %v, keyring %v", pairsErr, keyringErr)
		}
	}
}

// What a write of kept secrets cut short by a crash left is gone once they
// are loaded, so it outlives neither the keyring's depth nor a pair's
// generation.
func TestLeftoversOfKeptSecretsAreSwept(t *testing.T) {
	home := t.TempDir()
	var left []string
	for _, name := range []string{statedir.PairsFile, statedir.KeyringFile} {
		temp := filepath.Join(home, "."+name+".tmp-1234")
		if err := os.WriteFile(temp, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		left = append(left, temp)
	}
	if pairsErr, keyringErr := keptSecrets(home); pairsErr != nil || keyringErr != nil {
		t.Fatal(pairsErr, keyringErr)
	}
	for _, temp := range left {
		if _, err := os.Stat(temp); !os.IsNotExist(err) {
			t.Errorf("%s was left: %v", temp, err)
		}
	}
}
