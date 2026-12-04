package types

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// FoldName maps every name strings.EqualFold holds equal to one form, each
// rune the least of its folding orbit, so look-alike names can be refused.
func FoldName(s string) string {
	var b strings.Builder
	for _, r := range s {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		b.WriteRune(least)
	}
	return b.String()
}

// ValidateName checks a human label as the log takes it: valid UTF-8, no
// control or bidi characters, no surrounding space, within [MaxNameLen].
func ValidateName(s string) error { return ValidateText("name", s, MaxNameLen) }

// ValidateText applies [ValidateName]'s rules with its own limit; what names
// the string in the error.
func ValidateText(what, s string, limit int) error {
	if len(s) > limit {
		return fmt.Errorf("%s is %d bytes, over the %d limit", what, len(s), limit)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s is not valid UTF-8", what)
	}
	for _, r := range s {
		// Unicode Cc, plus DEL, plus the bidi and zero-width formatting
		// characters (Cf) that make one string display as another.
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
			(r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
			return fmt.Errorf("%s contains the control or formatting character U+%04X", what, r)
		}
	}
	if strings.Trim(s, " \t") != s {
		return fmt.Errorf("%s has leading or trailing whitespace", what)
	}
	return nil
}

// ValidateNewName is [ValidateName] for a name this build writes into a
// record: also none that ipc's printable replaces (Unicode Cc, Cf, Zl, Zp),
// nor surrounding Unicode space. Logs hold such names from earlier builds.
func ValidateNewName(s string) error {
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return fmt.Errorf("name contains the control or formatting character U+%04X", r)
		}
	}
	if strings.TrimSpace(s) != s {
		return errors.New("name has leading or trailing whitespace")
	}
	return ValidateName(s)
}
