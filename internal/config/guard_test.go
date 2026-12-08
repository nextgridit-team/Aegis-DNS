package config

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestValueErrorIsOnlyBuiltByTheConstructor is D21(a): the 256-byte cap is structural
// only if sites do not build the literal themselves. It matches CompositeLit types, so
// `ve := ValueError{...}; return &ve` is caught, but it is a syntax guard, not a
// proof: new(ValueError) with field assignment, or a type alias in another file, would
// still evade it. This parses the package's own source and fails
// on any ValueError composite literal outside newErr, so the next 61 sites cannot drift
// the way the previous 61 did.
func TestValueErrorIsOnlyBuiltByTheConstructor(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0

	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checked++

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name == "newErr" || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				ident, ok := lit.Type.(*ast.Ident)
				if !ok || ident.Name != "ValueError" {
					return true
				}
				t.Errorf("%s: ValueError literal at %s bypasses newErr (D21(a))",
					fset.Position(lit.Pos()).String(), fn.Name.Name)
				return true
			})
		}
	}

	if checked == 0 {
		t.Fatal("the guard parsed no files; it would pass vacuously")
	}
}

// TestMultibyteTokensStayValidUTF8 is D21(b): a cut inside a rune would ship invalid
// UTF-8 in Value, which JSON silently replaces with U+FFFD and the operator reads a
// mangled token.
func TestMultibyteTokensStayValidUTF8(t *testing.T) {
	long := strings.Repeat("é", 300) // 600 bytes
	_, err := decode(t, `{"log":{"level":"`+long+`"}}`)

	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
	if !utf8.ValidString(ve.Value) {
		t.Fatalf("Value is not valid UTF-8: %q", ve.Value)
	}
	if len(ve.Value) > maxToken+32 {
		t.Fatalf("Value not capped: %d bytes", len(ve.Value))
	}
	// The marker reports the untruncated escaped length: 600 bytes of 'é' plus quotes.
	if !strings.Contains(ve.Value, "(602 bytes)") {
		t.Fatalf("marker = %q, want the full escaped length", ve.Value[len(ve.Value)-20:])
	}
}

// TestConstructorTruncatesBothTokens pins the constructor itself rather than a caller.
func TestConstructorTruncatesBothTokens(t *testing.T) {
	e := newErr(strings.Repeat("f", 900), strings.Repeat("v", 900), "reason")
	if len(e.Field) > maxToken+32 || len(e.Value) > maxToken+32 {
		t.Fatalf("constructor did not cap: field %d, value %d", len(e.Field), len(e.Value))
	}
	if !strings.Contains(e.Field, "…(900 bytes)") || !strings.Contains(e.Value, "…(900 bytes)") {
		t.Fatalf("markers missing: field %q value %q", e.Field[len(e.Field)-16:], e.Value[len(e.Value)-16:])
	}
}

// TestTruncateIsCalledOnlyByTheConstructor is D23's structural half: the cap is applied
// in exactly one place, so no second application can exist to be spoofed or to drift.
func TestTruncateIsCalledOnlyByTheConstructor(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0

	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checked++
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if fn.Name.Name == "truncate" || fn.Name.Name == "newErr" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "truncate" {
					t.Errorf("%s: truncate called from %s, not from newErr (D23)",
						fset.Position(call.Pos()).String(), fn.Name.Name)
				}
				return true
			})
		}
	}
	if checked == 0 {
		t.Fatal("the guard parsed no files; it would pass vacuously")
	}
}
