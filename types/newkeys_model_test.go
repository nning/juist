package types

import (
	"crypto/sha256"
	"testing"

	"github.com/nning/juist/internal/modelspec"
)

// A member's and an admin key's endorsement of their new keys, and an admin
// key's of its new signing key, are what models/newkeys.pv says.
func TestNewKeysFollowTheModel(t *testing.T) {
	spec, err := modelspec.Read("../models/newkeys.pv")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range spec.Mismatches(map[string]string{"LabelNewKeys": LabelNewKeys, "LabelEndorsement": LabelEndorsement}) {
		t.Error(m)
	}
	priv, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	id, key := priv.Public(), priv.SigningKey87()
	var hybrid HybridKey
	cur := RecipientKey{X25519: X25519Key{1}, MLKEM: MLKEMKey{2}}
	v := map[string][]byte{"identity": id[:], "signing": key.Bytes(), "hybrid": hybrid[:],
		"x25519": cur.X25519[:], "mlkem": cur.MLKEM[:]}
	for name, got := range map[string]Hash{
		"newKeys":      newKeysEndorsement(id, &key, &hybrid, &cur),
		"adminNewKeys": newKeysEndorsement(id, &key, &hybrid, nil),
		"endorsement":  endorsement(id, &key),
	} {
		b, err := spec.Join(name, v)
		if err != nil {
			t.Fatal(err)
		}
		if Hash(sha256.Sum256(b)) != got {
			t.Errorf("%s is not the model's", name)
		}
	}
}
