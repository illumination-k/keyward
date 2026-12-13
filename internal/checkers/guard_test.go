// Package checkers holds one package per tool; this file only guards them.
package checkers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// credentialName matches field names and struct tags that hold a credential.
var credentialName = regexp.MustCompile(`(?i)token|secret|passw|private.?key|key.?data|access.?key|credential`)

// pathFields hold file paths that point at credentials, or settings about
// them, not credentials.
var pathFields = map[string]bool{"TokenFile": true, "ClientKey": true, "CredentialPluginPolicy": true}

// TestCredentialFieldsAreSecretValues fails when a decoded struct field that
// looks like a credential is a plain string or byte slice: such a field keeps
// the value in memory, where a %+v or a JSON dump can print it. Use
// secret.Value, which keeps only whether the field was present.
func TestCredentialFieldsAreSecretValues(t *testing.T) {
	files, err := filepath.Glob("*/*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path) //nolint:gosec // reading this repository's own sources
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			st, ok := n.(*ast.StructType)
			if !ok {
				return true
			}
			for _, field := range st.Fields.List {
				if !isRawValue(field.Type) {
					continue
				}
				tag := ""
				if field.Tag != nil {
					tag = field.Tag.Value
				}
				for _, name := range field.Names {
					if pathFields[name.Name] {
						continue
					}
					if credentialName.MatchString(name.Name) || credentialName.MatchString(tag) {
						t.Errorf("%s: field %s %s is a raw %s; use secret.Value", fset.Position(field.Pos()), name.Name, tag, types(field.Type))
					}
				}
			}
			return true
		})
	}
}

// isRawValue reports whether expr is string, []byte or a map with such
// values: types that keep a decoded value as is.
func isRawValue(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name == "string" || e.Name == "any"
	case *ast.ArrayType:
		id, ok := e.Elt.(*ast.Ident)
		return ok && (id.Name == "byte" || id.Name == "string")
	case *ast.MapType:
		return isRawValue(e.Value)
	case *ast.InterfaceType:
		return true
	}
	return false
}

func types(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.ArrayType:
		return "[]" + types(e.Elt)
	case *ast.MapType:
		return "map[" + types(e.Key) + "]" + types(e.Value)
	}
	return "value"
}
