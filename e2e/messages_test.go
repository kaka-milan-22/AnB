package e2e

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Scan project-controlled text, never user input or localized OS dialogs.
// Go tests intentionally include non-English synthetic secrets.
func TestEnglishMessages(t *testing.T) {
	nonEnglish := regexp.MustCompile(`[\p{Han}，。；：！？、]`)
	for _, root := range []string{"../cmd", "../internal", "../scripts"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if strings.HasPrefix(d.Name(), ".") && path != root {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			switch filepath.Ext(path) {
			case ".go":
				set := token.NewFileSet()
				f, e := parser.ParseFile(set, path, nil, parser.SkipObjectResolution)
				if e != nil {
					return e
				}
				ast.Inspect(f, func(n ast.Node) bool {
					if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						s, _ := strconv.Unquote(lit.Value)
						if nonEnglish.MatchString(s) {
							t.Errorf("check message at %s", set.Position(lit.Pos()))
						}
					}
					return true
				})
			case ".m", ".h", ".swift", ".command", ".sh", ".py", "":
				b, e := os.ReadFile(path)
				if e != nil {
					return e
				}
				for i, line := range strings.Split(string(b), "\n") {
					line = strings.TrimSpace(line)
					if !strings.HasPrefix(line, "//") && !strings.HasPrefix(line, "#") && nonEnglish.MatchString(line) {
						t.Errorf("check message at %s:%d", path, i+1)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
