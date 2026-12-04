package types

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"github.com/nning/juist/internal/malformed"
)

// ErrNonCanonical is returned when input decodes but is not the encoding this
// package would produce: two encodings would be two hashes for one signature.
var ErrNonCanonical = errors.New("types: non-canonical encoding")

// encMode is CTAP2 canonical CBOR: minimal lengths, definite lengths only, map
// keys sorted bytewise, no tags.
var encMode = func() cbor.EncMode {
	m, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		// Constant options; unreachable.
		panic(fmt.Sprintf("types: building CBOR encoder: %v", err))
	}
	return m
}()

// StrictDecOptions are every parser's decoder options: duplicate keys,
// indefinite lengths, tags, unknown fields and invalid UTF-8 are refused, each
// a way for two byte strings to mean one message.
func StrictDecOptions(maxNested, maxArray, maxPairs int) cbor.DecOptions {
	return cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
		MaxNestedLevels:   maxNested,
		MaxArrayElements:  maxArray,
		MaxMapPairs:       maxPairs,
	}
}

// decMode is [StrictDecOptions] with the record limits; [DecodeCanonical]'s
// round trip catches the rest, such as non-minimal integers and key order.
var decMode = func() cbor.DecMode {
	m, err := StrictDecOptions(maxNestedLevels, maxArrayElements, maxMapPairs).DecMode()
	if err != nil {
		panic(fmt.Sprintf("types: building CBOR decoder: %v", err))
	}
	return m
}()

func encode(v any) ([]byte, error) {
	b, err := encMode.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("types: encoding: %w", err)
	}
	if len(b) > MaxRecordSize {
		return nil, fmt.Errorf("types: encoded record is %d bytes, over the %d limit", len(b), MaxRecordSize)
	}
	if err := checkElements(b, MaxRecordSize); err != nil {
		return nil, err
	}
	return b, nil
}

// mustEncode is encode for validated values; it panics on failure.
func mustEncode(v any) []byte {
	b, err := encMode.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("types: encoding a validated value failed: %v", err))
	}
	return b
}

// DecodeCanonical decodes b, at most limit bytes, by dec into a T, and refuses
// it unless re-encoding yields exactly b. Before decoding it refuses more
// than limit/[bytesPerElement] array elements in all, or limit/[bytesPerNull]
// null ones.
func DecodeCanonical[T any](dec cbor.DecMode, b []byte, limit int) (_ T, err error) {
	defer malformed.Recover(&err)
	var zero, v T
	if len(b) == 0 || len(b) > limit {
		return zero, fmt.Errorf("types: an input of %d bytes, empty or over the %d limit", len(b), limit)
	}
	if err := checkElements(b, limit); err != nil {
		return zero, err
	}
	// Unmarshal, not a streaming Decoder, refuses bytes after the first item.
	if err := dec.Unmarshal(b, &v); err != nil {
		return zero, fmt.Errorf("types: decoding: %w", err)
	}
	if re, err := encMode.Marshal(v); err != nil || !bytes.Equal(re, b) {
		return zero, ErrNonCanonical
	}
	return v, nil
}

// bytesPerElement is the share of an input's limit one array element takes:
// MaxArrayElements bounds one array, not their sum, and a one-byte element
// can decode into a 32-byte key.
const bytesPerElement = 16

// bytesPerNull is the same for a null element, which also re-encodes as a
// zero key's 34 bytes; values here hold few, such as a nil []byte.
const bytesPerNull = 1024

// maxScanDepth is deeper than any decoder here allows.
const maxScanDepth = 32

// checkElements refuses b, an input of at most limit bytes, if its arrays
// hold more than limit/bytesPerElement elements in all or limit/bytesPerNull
// null ones. It leaves truncated input to the decoder.
func checkElements(b []byte, limit int) error {
	type level struct {
		array bool
		left  uint64
	}
	var stack [maxScanDepth]level
	depth := 0
	budget, nulls := uint64(limit/bytesPerElement), limit/bytesPerNull
	for off := 0; off < len(b); {
		major, ai := b[off]>>5, b[off]&0x1f
		off++
		var n uint64
		switch {
		case ai < 24:
			n = uint64(ai)
		case ai < 28:
			w := 1 << (ai - 24)
			if len(b)-off < w {
				return nil
			}
			for _, c := range b[off : off+w] {
				n = n<<8 | uint64(c)
			}
			off += w
		default:
			return errors.New("types: an indefinite length or a reserved value")
		}
		inArray := depth > 0 && stack[depth-1].array
		if major == 7 && (ai == 22 || ai == 23) && inArray {
			if nulls == 0 {
				return fmt.Errorf("types: more than %d null array elements", limit/bytesPerNull)
			}
			nulls--
		}
		rest := uint64(len(b) - off)
		if major >= 2 && major <= 4 && n > rest || major == 5 && n > rest/2 {
			return nil
		}
		var open level
		switch major {
		case 2, 3:
			off += int(n)
		case 4:
			if n > budget {
				return fmt.Errorf("types: more than %d array elements", limit/bytesPerElement)
			}
			budget -= n
			open = level{array: true, left: n}
		case 5:
			open = level{left: 2 * n}
		case 6:
			open = level{array: inArray, left: 1}
		}
		if open.left > 0 {
			if depth == maxScanDepth {
				return errors.New("types: an input nested too deep")
			}
			stack[depth] = open
			depth++
			continue
		}
		for depth > 0 && stack[depth-1].left == 1 {
			depth--
		}
		if depth == 0 {
			return nil
		}
		stack[depth-1].left--
	}
	return nil
}
