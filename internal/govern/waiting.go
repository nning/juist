package govern

import (
	"slices"
	"time"

	"github.com/nning/juist/internal/waiting"
	"github.com/nning/juist/trust/log"
	"github.com/nning/juist/trust/secrets"
	"github.com/nning/juist/types"
)

// AdminRecipient is an admin key's encryption key in a network at schema v,
// which follows from it.
func AdminRecipient(priv types.PrivateIdentity, v types.SchemaVersion) (types.RecipientKey, error) {
	keys, err := secrets.AdminRecipient(priv.Seed())
	if err != nil {
		return types.RecipientKey{}, err
	}
	return keys.Recipient(v)
}

// Sign adds the admin key priv's signature to aum, as the network at state
// takes it; a cut-over's carries the key's new keys. With a nil state, as
// without the log, it signs as the record's signatures so far were made. The
// first signature, at schema 28 on, stamps the record as written now.
func Sign(state *log.State, aum *types.AUM, priv types.PrivateIdentity, now time.Time) error {
	if state != nil && state.Schema() >= types.SchemaMLDSA87 && len(aum.Signatures) == 0 && aum.Written == 0 {
		aum.Written = uint64(now.Unix())
	}
	switch {
	case state == nil:
		v := types.CurrentSchema
		if slices.ContainsFunc(aum.Signatures, func(s types.Signature) bool {
			return s.PQ != nil && len(s.PQ.Bytes()) == types.PQSigSize44
		}) {
			v = types.SchemaNewKeys
		}
		return aum.SignAt(priv, v)
	case aum.Kind != types.KindCutOver:
		return aum.SignAt(priv, state.Schema())
	}
	keys, err := secrets.AdminRecipient(priv.Seed())
	if err != nil {
		return err
	}
	return log.SignCutOver(aum, priv, keys.Hybrid())
}

// Seal is aum as a change waiting for votes, sealed to every admin of state's
// network that has an encryption key, signed by signer and expiring after
// ttl from now; proposer is who proposed it, zero for signer. held are the
// copies the device holds: one that replaces signer's last copy of aum says
// so by a later time, and is held a second at least.
func Seal(state *log.State, aum *types.AUM, signer types.PrivateIdentity, proposer types.Identity, held [][]byte,
	now time.Time, ttl time.Duration) (*waiting.Change, error) {
	id, err := waiting.ID(signer, aum)
	if err != nil {
		return nil, err
	}
	for _, b := range held {
		if c, err := waiting.Decode(b); err == nil && c.ID == id && c.Signer == signer.Public() &&
			c.Issued >= now.Unix() {
			next := time.Unix(c.Issued+1, 0)
			ttl = max(ttl-next.Sub(now), time.Second)
			now = next
		}
	}
	return waiting.Seal(state.GenesisHash(), state.Schema(), aum, state.Admins(), state.SigningKey, signer, proposer, now, ttl)
}
