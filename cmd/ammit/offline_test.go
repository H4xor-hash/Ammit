package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// docs/privacy.md lists every connection the program makes. A package that is
// not listed here must not gain the means to make one unnoticed, and no web
// address may be built in.
func TestNoHiddenConnections(t *testing.T) {
	mayConnect := map[string]bool{
		"internal/hostscan": true, "internal/notify": true, "internal/respond": true,
		"internal/api": true, "internal/ingest": true, "internal/daemon": true,
	}
	address := regexp.MustCompile(`https?://[a-zA-Z0-9-]+\.[a-zA-Z0-9]`)
	checked := 0
	for _, root := range []string{"../../cmd", "../../internal", "../../api", "../../rules"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
				return err
			}
			checked++
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			dir := filepath.ToSlash(strings.TrimPrefix(filepath.Dir(path), filepath.FromSlash("../../")))
			for _, imp := range file.Imports {
				name, _ := strconv.Unquote(imp.Path.Value)
				if (name == "net/http" || name == "crypto/tls" || name == "os/exec") && !mayConnect[dir] {
					t.Errorf("%s imports %s; add it to docs/privacy.md and to this test if that is intended", path, name)
				}
			}
			if dials := calls(file, "net", "Dial"); len(dials) > 0 && !mayConnect[dir] {
				t.Errorf("%s calls net.%s", path, dials[0])
			}
			for _, lit := range literals(file) {
				if address.MatchString(lit) && !strings.Contains(lit, "http://127.0.0.1") {
					t.Errorf("%s has a built-in address: %s", path, lit)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 20 {
		t.Errorf("only %d files checked", checked)
	}
}

func literals(file *ast.File) (out []string) {
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			out = append(out, lit.Value)
		}
		return true
	})
	return out
}

// calls returns the functions of a package that a file uses and whose names begin with prefix.
func calls(file *ast.File, pkg, prefix string) (out []string) {
	ast.Inspect(file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && strings.HasPrefix(sel.Sel.Name, prefix) {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == pkg {
				out = append(out, sel.Sel.Name)
			}
		}
		return true
	})
	return out
}
