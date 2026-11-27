package types

import (
	"go/ast"
	"go/parser"
	"go/token"
	gotypes "go/types"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// secretCompares are the places where a secret, or what only its holder can
// compute, is compared: each with subtle.ConstantTimeCompare or hmac.Equal,
// never with ==, != or bytes.Equal. docs/12-validating.md lists them.
var secretCompares = []struct{ file, fn, expr string }{
	{"trust/enroll/session.go", "AcceptHello", "keys.confirmGuest"},
	{"trust/enroll/session.go", "Join", "keys.confirmHost"},
	{"internal/pairkey/pair.go", "takeAsLeader", "check(k, roleFollower)"},
	{"internal/pairkey/pair.go", "takeAsFollower", "check(o.Key, roleLeader)"},
	{"types/keys.go", "Equal", "p.priv"},
	{"trust/secrets/secrets.go", "Equal", "s[:]"},
}

func TestSecretsAreComparedInConstantTime(t *testing.T) {
	for _, c := range secretCompares {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", c.file), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != c.fn || fn.Body == nil {
				continue
			}
			walkWithParent(fn.Body, nil, func(n, parent ast.Node) {
				e, ok := n.(ast.Expr)
				if !ok || gotypes.ExprString(e) != c.expr {
					return
				}
				found++
				if !constantTimeUse(e, parent) {
					t.Errorf("%s: %s compares %s other than in constant time", c.file, c.fn, c.expr)
				}
			})
		}
		if found == 0 {
			t.Errorf("%s: %s no longer compares %s", c.file, c.fn, c.expr)
		}
	}
}

// macLike are the names of values that are MACs or confirmations.
var macLike = map[string]bool{"MAC": true, "mac": true, "Check": true, "check": true,
	"confirmGuest": true, "confirmHost": true}

// Beyond the places listed, no MAC or confirmation anywhere is
// compared with ==, != or bytes.Equal.
func TestNoMACIsComparedByEquality(t *testing.T) {
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") && d.Name() != ".." || d.Name() == "website" ||
			d.Name() == "build" || d.Name() == "android" || d.Name() == "interop") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var operands []ast.Expr
			switch x := n.(type) {
			case *ast.BinaryExpr:
				if x.Op == token.EQL || x.Op == token.NEQ {
					operands = []ast.Expr{x.X, x.Y}
				}
			case *ast.CallExpr:
				if s := gotypes.ExprString(x.Fun); s == "bytes.Equal" || s == "slices.Equal" {
					operands = x.Args
				}
			}
			for _, o := range operands {
				if namesMAC(o) && !isNil(operands) {
					t.Errorf("%s: %s compares a MAC by equality", path, gotypes.ExprString(n.(ast.Expr)))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// namesMAC reports whether e names a MAC-like value.
func namesMAC(e ast.Expr) bool {
	hit := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if macLike[x.Name] {
				hit = true
			}
		case *ast.CallExpr:
			if isConversion(x.Fun) {
				return true
			}
			// What a call returns is not named by its arguments.
			ast.Inspect(x.Fun, func(m ast.Node) bool {
				if id, ok := m.(*ast.Ident); ok && macLike[id.Name] {
					hit = true
				}
				return true
			})
			return false
		}
		return true
	})
	return hit
}

// isConversion reports whether fun, a call's, converts to a string or a
// byte slice, which names what it converts.
func isConversion(fun ast.Expr) bool {
	if id, ok := fun.(*ast.Ident); ok {
		return id.Name == "string"
	}
	_, ok := fun.(*ast.ArrayType)
	return ok
}

func isNil(operands []ast.Expr) bool {
	return slices.ContainsFunc(operands, func(o ast.Expr) bool {
		id, ok := o.(*ast.Ident)
		return ok && id.Name == "nil"
	})
}

func walkWithParent(n, parent ast.Node, visit func(n, parent ast.Node)) {
	visit(n, parent)
	ast.Inspect(n, func(c ast.Node) bool {
		if c == nil || c == n {
			return c == n
		}
		walkWithParent(c, n, visit)
		return false
	})
}

// constantTimeUse reports whether e, a child of parent, is an argument of a
// constant-time comparison, or compared with nil.
func constantTimeUse(e ast.Expr, parent ast.Node) bool {
	switch p := parent.(type) {
	case *ast.CallExpr:
		s := gotypes.ExprString(p.Fun)
		return s == "subtle.ConstantTimeCompare" || s == "hmac.Equal"
	case *ast.BinaryExpr:
		if p.Op != token.EQL && p.Op != token.NEQ {
			return false
		}
		other := p.X
		if other == e {
			other = p.Y
		}
		id, ok := other.(*ast.Ident)
		return ok && id.Name == "nil"
	}
	return false
}
