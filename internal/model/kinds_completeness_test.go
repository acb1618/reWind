package model

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// scanChangeKindConsts parses every non-test .go file in dir and returns
// the string value of every const declared with the explicit type
// ChangeKind, e.g. `KindFoo ChangeKind = "foo.bar"`. It is source-
// scanning rather than a hand-maintained list specifically so the check
// below can't itself drift from the real constants — it is the source
// of truth by construction.
func scanChangeKindConsts(dir string) ([]string, error) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	var kinds []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			return nil, err
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				ident, ok := vs.Type.(*ast.Ident)
				if !ok || ident.Name != "ChangeKind" {
					continue
				}
				for _, val := range vs.Values {
					lit, ok := val.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					unquoted, err := strconv.Unquote(lit.Value)
					if err != nil {
						continue
					}
					kinds = append(kinds, unquoted)
				}
			}
		}
	}
	return kinds, nil
}

// TestKindsCompleteness enforces architecture.md's rule: every declared
// ChangeKind constant has exactly one Kinds entry, and vice versa. It
// passes vacuously today because Step 2 declares zero ChangeKind
// constants — the taxonomy is Step 7's job. From the moment Step 7
// adds constants and Kinds entries side by side, this test starts
// doing real enforcement with no changes needed here.
func TestKindsCompleteness(t *testing.T) {
	declared, err := scanChangeKindConsts(".")
	if err != nil {
		t.Fatalf("scanChangeKindConsts: %v", err)
	}

	declaredSet := make(map[string]bool, len(declared))
	for _, k := range declared {
		declaredSet[k] = true
	}

	for k := range declaredSet {
		if _, ok := Kinds[ChangeKind(k)]; !ok {
			t.Errorf("ChangeKind constant %q has no entry in Kinds", k)
		}
	}
	for k, spec := range Kinds {
		if !declaredSet[string(k)] {
			t.Errorf("Kinds entry %q has no corresponding declared ChangeKind constant", k)
		}
		if spec.Kind != k {
			t.Errorf("Kinds[%q].Kind = %q, want %q", k, spec.Kind, k)
		}
	}
}

// TestScanChangeKindConsts_DetectsDeclaredConstants proves the scanner
// itself works, using a local fixture rather than a production const.
// Without this, TestKindsCompleteness passing today (zero constants)
// could equally mean "nothing to check" or "the scanner is broken" —
// this pins down which one it is.
func TestScanChangeKindConsts_DetectsDeclaredConstants(t *testing.T) {
	dir := t.TempDir()
	fixture := `package fixture

type ChangeKind string

const (
	KindExampleOne ChangeKind = "example.one"
	KindExampleTwo ChangeKind = "example.two"
)

const NotAChangeKind string = "not.tracked"
`
	if err := os.WriteFile(filepath.Join(dir, "fixture.go"), []byte(fixture), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	got, err := scanChangeKindConsts(dir)
	if err != nil {
		t.Fatalf("scanChangeKindConsts: %v", err)
	}

	want := map[string]bool{"example.one": true, "example.two": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want exactly %v", got, want)
	}
	for _, k := range got {
		if !want[k] {
			t.Errorf("unexpected scanned kind %q", k)
		}
	}
}
