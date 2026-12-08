// Command releasesig makes the release's SLH-DSA key and signs SHA256SUMS
// with it, pure and with an empty context, as OpenSSL 3.5 and
// packaging/slhdsa-verify check it.
//
//	releasesig keygen KEYFILE   writes the private key, prints the public PEM
//	releasesig sign KEYFILE FILE  writes FILE.slhdsa
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const param = slhdsa.SHA2_256s

// spkiPrefix is the DER of a SubjectPublicKeyInfo for id-slh-dsa-sha2-256s
// (2.16.840.1.101.3.4.3.24), up to the 64-byte key.
var spkiPrefix = []byte{
	0x30, 0x50, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18,
	0x03, 0x41, 0x00,
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "releasesig:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	switch {
	case len(args) == 2 && args[0] == "keygen":
		return keygen(args[1], out)
	case len(args) == 3 && args[0] == "sign":
		return signFile(args[1], args[2])
	}
	return errors.New("usage: releasesig keygen KEYFILE | sign KEYFILE FILE")
}

func keygen(path string, out io.Writer) error {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, param)
	if err != nil {
		return err
	}
	b, err := priv.MarshalBinary()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	p, err := publicPEM(pub)
	if err != nil {
		return err
	}
	_, err = out.Write(p)
	return err
}

func publicPEM(pub slhdsa.PublicKey) ([]byte, error) {
	raw, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: append(bytes.Clone(spkiPrefix), raw...)}), nil
}

func signFile(keyPath, path string) error {
	b, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	priv := slhdsa.PrivateKey{ID: param}
	if err := priv.UnmarshalBinary(b); err != nil {
		return fmt.Errorf("%s: %w", keyPath, err)
	}
	msg, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sig, err := slhdsa.SignRandomized(&priv, rand.Reader, slhdsa.NewMessage(msg), nil)
	if err != nil {
		return err
	}
	pub := priv.PublicKey()
	if !slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, nil) {
		return errors.New("the signature made does not verify")
	}
	return os.WriteFile(path+".slhdsa", sig, 0o644)
}
