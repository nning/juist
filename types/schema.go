package types

import "fmt"

// A SchemaVersion is the record schema a network's log is written under; no
// field is added without one. Raised only by [KindSchemaUpgrade]. A build
// meeting one it does not implement stops applying records rather than act
// on a subset of what its peers act on.
type SchemaVersion uint16

// CurrentSchema is the schema this build implements.
const CurrentSchema SchemaVersion = 28

// SchemaPairFS is the first schema whose builds draw a pair key's every
// generation from an ML-KEM key the leader forgets, with a peer announcing
// it; a network at it takes no generation without one.
const SchemaPairFS SchemaVersion = 26

// SchemaNewKeys is the first schema whose members announce their ML-DSA-87
// and MLKEM1024-P384 keys, and whose messages carry an ML-DSA-87 signature
// beside the ML-DSA-44 one, which older strict decoders refuse; it has at
// most [MaxNodes] members.
const SchemaNewKeys SchemaVersion = 27

// SchemaMLDSA87 is the cut-over, reached by [KindCutOver] alone: records are
// signed by ML-DSA-87 and epochs sealed under [SuiteHybridP384MLKEM1024],
// with at most [MaxNodes] members.
const SchemaMLDSA87 SchemaVersion = 28

// MinSchema is the lowest schema this build reads.
const MinSchema SchemaVersion = 25

// ErrBelowMinSchema is a state older than [MinSchema].
var ErrBelowMinSchema = fmt.Errorf("this juist reads %v and later", MinSchema)

func (v SchemaVersion) String() string { return fmt.Sprintf("schema %d", uint16(v)) }
