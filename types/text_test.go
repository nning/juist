package types

import (
	"bytes"
	"testing"
	"unicode"
)

// A name this build writes holds no character that renders as nothing or
// reorders the text, so two names that print alike are alike to the log too.
func TestANewNameHoldsNoInvisibleOrBidiCharacter(t *testing.T) {
	for _, s := range []string{"a\u061cb", "a\u00adb", "a\u180eb", "a\u2028b", "a\u2029b", "a\u2060b",
		"a\u2064b", "a\u206ab", "a\ufff9b", "a\U000e0041b", "\u00a0a", "a\u3000", "a\u2007"} {
		if ValidateNewName(s) == nil {
			t.Errorf("ValidateNewName(%+q) = nil", s)
		}
	}
	for _, tab := range []*unicode.RangeTable{unicode.Cc, unicode.Cf, unicode.Bidi_Control, unicode.Zl, unicode.Zp} {
		for r := rune(0); r <= unicode.MaxRune; r++ {
			if unicode.Is(tab, r) && ValidateNewName("a"+string(r)+"b") == nil {
				t.Errorf("ValidateNewName(%+q) = nil", "a"+string(r)+"b")
			}
		}
	}
	for _, s := range []string{"laptop", "Bob's Café", "a b", "ノート"} {
		if err := ValidateNewName(s); err != nil {
			t.Errorf("ValidateNewName(%q) = %v", s, err)
		}
	}
}

// A log takes the names an earlier build wrote, which the rule for new names
// refuses: a record of one must not stop a store from opening.
func TestANameAnEarlierBuildWroteIsTaken(t *testing.T) {
	for _, s := range []string{"caf\u00ade", "tablet\u3000", "a\u2060b", "a\u061cb", "a\u2028b", "\u00a0a"} {
		if err := ValidateName(s); err != nil {
			t.Errorf("ValidateName(%+q) = %v", s, err)
		}
	}
	for _, s := range []string{"a\u200bb", "a\u202eb", "a\u0085b", " a", "a\t"} {
		if ValidateName(s) == nil {
			t.Errorf("ValidateName(%+q) = nil", s)
		}
	}
}

// A member's encryption key this build writes is one the others can seal to:
// a small-order X25519 point or an ML-KEM key that is no encapsulation key
// would stop every change that seals to all members until it is removed. A
// log takes them all the same, as an earlier build did.
func TestAMembersEncryptionKeyIsOneToSealTo(t *testing.T) {
	var badMLKEM MLKEMKey
	for i := range badMLKEM {
		badMLKEM[i] = 0xff
	}
	id := mustIdentity(t).Public()
	epoch := &EpochRecord{Epoch: 2, Commit: EpochCommit([]byte("s")),
		Wraps: []EpochWrap{{Recipient: id, Sealed: bytes.Repeat([]byte{7}, SealedSecretSize)}}}
	if err := (&RecipientKey{X25519: X25519Key{2}, MLKEM: MLKEMKey{3}}).Sealable(); err != nil {
		t.Fatalf("good keys: %v", err)
	}
	for _, c := range []struct {
		what, want string
		x          X25519Key
		m          MLKEMKey
	}{
		{"a small-order X25519 key", "encryption key has an unusable X25519 key", X25519Key{1}, MLKEMKey{3}},
		{"an ML-KEM key no encapsulation key", "encryption key has an unusable ML-KEM key", X25519Key{2}, badMLKEM},
	} {
		n := NodeRecord{Identity: id, Name: "laptop", WireGuard: WGKey{1}, X25519: c.x, MLKEM: c.m}
		a := AUM{Kind: KindRotateNodeKey, Prev: &Hash{1}, Subject: &id, Epoch: epoch,
			Keys: &NodeKeys{WireGuard: WGKey{1}, X25519: c.x, MLKEM: c.m}}
		if err := n.StaticValidate(); err != nil {
			t.Errorf("NodeRecord.StaticValidate with %s: %v", c.what, err)
		}
		if err := a.ValidateUnsigned(); err != nil {
			t.Errorf("rotate-node-key ValidateUnsigned with %s: %v", c.what, err)
		}
		if err := (&RecipientKey{X25519: c.x, MLKEM: c.m}).Sealable(); err == nil || err.Error() != c.want {
			t.Errorf("RecipientKey.Sealable with %s = %v, want %q", c.what, err, c.want)
		}
	}
}
