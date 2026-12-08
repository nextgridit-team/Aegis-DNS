package dns

// The panic house rule (D48) holds only while every identity prefix goes through
// parsePrefix. This test is what keeps that true: it reads the package's own source and
// fails if any netip.ParsePrefix/netip.ParseAddr call appears outside parsePrefix, which
// is the shape a future author would reach for and which would silently bypass the rule.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestNetipParsingGoesThroughParsePrefix(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package directory: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		// The one function allowed to call netip parsing.
		var allowedStart, allowedEnd token.Pos
		ast.Inspect(file, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncDecl)
			if ok && fn.Name.Name == "parsePrefix" {
				allowedStart, allowedEnd = fn.Pos(), fn.End()
			}
			return true
		})

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "netip" {
				return true
			}
			switch sel.Sel.Name {
			case "ParsePrefix", "ParseAddr":
			default:
				return true
			}
			pos := fset.Position(sel.Pos())
			if allowedStart != token.NoPos && sel.Pos() >= allowedStart && sel.Pos() <= allowedEnd {
				return true
			}
			t.Errorf("%s: netip.%s is called outside parsePrefix; route it through parsePrefix so a "+
				"parse error cannot be swallowed into an unbound source (D48)", pos, sel.Sel.Name)
			return true
		})
	}
}
