package types

import (
	"crypto/mldsa"
	"strings"
	"testing"
)

// An admin key's token carries its signing key and the endorsement binding
// the two; one whose endorsement is not the identity's is refused, so no one
// handing a token on can swap in a key of their own.
func TestAnAdminKeyTokenIsEndorsed(t *testing.T) {
	admin, other := mustIdentity(t), mustIdentity(t)
	text, err := AdminKeyText(admin)
	if err != nil {
		t.Fatal(err)
	}
	id, key, e, err := ParseAdminKey(text, CurrentSchema)
	if err != nil || id != admin.Public() || *key != admin.SigningKey87() || !id.VerifyEndorsement(key, *e) {
		t.Fatalf("parsing a token: %v", err)
	}
	if _, k44, e44, err := ParseAdminKey(text, SchemaNewKeys); err != nil || *k44 != admin.SigningKey44() ||
		!id.VerifyEndorsement(k44, *e44) {
		t.Fatalf("parsing a token for a network below the cut-over: %v", err)
	}
	theirs, _ := AdminKeyText(other)
	_, keyText, _ := strings.Cut(theirs, ".")
	swapped := admin.Public().String() + "." + keyText
	if _, _, _, err := ParseAdminKey(swapped, CurrentSchema); err == nil {
		t.Fatal("a token naming another identity's signing key and endorsement was taken")
	}
	if _, _, _, err := ParseAdminKey(strings.SplitN(text, ".", 3)[0]+"."+strings.SplitN(text, ".", 3)[1], CurrentSchema); err == nil {
		t.Fatal("a token with no endorsement was taken")
	}
	if id, key, _, err := ParseAdminKey(admin.Public().String(), CurrentSchema); err != nil || id != admin.Public() || key != nil {
		t.Fatalf("an identity alone: %v, %v", key, err)
	}

	k := AdminKey{Public: admin.Public(), Votes: 1, Signing: key, Endorsement: other.Endorsement(CurrentSchema)}
	if err := k.StaticValidate(); err == nil {
		t.Fatal("an admin key whose endorsement is another's validated")
	}
	k.Endorsement = nil
	if err := k.StaticValidate(); err == nil {
		t.Fatal("an admin key with a signing key and no endorsement validated")
	}
}

// Past the cut-over a key signs by ML-DSA-87, below it by ML-DSA-44, each as
// crypto/mldsa's parameter set verifies it.
func TestTheSigningKeyIsTheIntendedParameterSet(t *testing.T) {
	priv := mustIdentity(t)
	msg := []byte("a record's digest")
	for v, params := range map[SchemaVersion]mldsa.Parameters{SchemaMLDSA87: mldsa.MLDSA87(), SchemaNewKeys: mldsa.MLDSA44()} {
		key := priv.SigningKeyAt(v)
		sig, err := priv.SignPQAt(v, msg)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := mldsa.NewPublicKey(params, key.Bytes())
		if err != nil {
			t.Fatalf("at %v the signing key is not %v: %v", v, params, err)
		}
		if err := mldsa.Verify(pub, msg, sig.Bytes(), nil); err != nil {
			t.Fatalf("at %v the signature is not %v's: %v", v, params, err)
		}
	}
}
