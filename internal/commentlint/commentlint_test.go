package commentlint

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	link        = regexp.MustCompile(`(?i)\bhttps?://[\pL\pN\[]`)
	goDirective = regexp.MustCompile(`^//go:[a-z]`)
)

func TestEveryCommentHasLink(t *testing.T) {
	root := os.DirFS("../..")
	checked := 0
	err := fs.WalkDir(root, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			base := entry.Name()
			if name != "." && (strings.HasPrefix(base, ".") || base == "vendor" || base == "testdata") {
				return fs.SkipDir
			}
			return nil
		}
		if path.Ext(name) != ".go" {
			return nil
		}
		source, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		checked++
		lines, err := unlinkedComments(name, source)
		if err != nil {
			t.Error(err)
		}
		for _, line := range lines {
			t.Errorf("%s:%d: comment has no link; add an http(s) URL or delete the comment", name, line)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("found no Go files to check")
	}
}

func TestUnlinkedComments(t *testing.T) {
	cases := []struct {
		name    string
		source  string
		want    []int
		wantErr bool
	}{
		{name: "no comments", source: "package a\n\nvar u = \"// not a comment\"\n"},
		{name: "link covers its whole group", source: "// Why:\n// https://example.com/why\npackage a\n"},
		{name: "link does not cover the next group", source: "// https://example.com/why\n\n// Package a.\npackage a\n", want: []int{3}},
		{name: "no link", source: "// Package a.\npackage a\n", want: []int{1}},
		{name: "link needs a scheme and host", source: "package a\n\n// https://\n\n// https:///path\n\n// example.com\n\n// ftp://example.com\n", want: []int{3, 5, 7, 9}},
		{name: "trailing comment", source: "package a\n\nvar a int // why\n\nvar b int // https://example.com\n", want: []int{3}},
		{name: "block comment", source: "package a\n\n/*\nwhy\n*/\n\n/* http://localhost:80 */\n", want: []int{3}},
		{name: "directives", source: "//go:build ignore\n\npackage a\n\n//go:noinline\nfunc f() {}\n"},
		{name: "code behind a build tag", source: "//go:build integration\n\npackage a\n\n// why\n", want: []int{5}},
		{name: "directive does not exempt prose or lend its link", source: "package a\n\n// Prose.\n//\n//go:generate fetch https://example.com\nvar a int\n\n// go:noinline\n", want: []int{3, 8}},
		{name: "unparseable", source: "not go", wantErr: true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got, err := unlinkedComments("a.go", []byte(tt.source))
			if (err != nil) != tt.wantErr || !slices.Equal(got, tt.want) {
				t.Fatalf("unlinkedComments = %v, %v; want %v, error %t", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func unlinkedComments(name string, source []byte) ([]int, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, source, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var lines []int
	for _, group := range file.Comments {
		first, linked := token.NoPos, false
		for _, comment := range group.List {
			if goDirective.MatchString(comment.Text) {
				continue
			}
			if first == token.NoPos {
				first = comment.Pos()
			}
			linked = linked || link.MatchString(comment.Text)
		}
		if first != token.NoPos && !linked {
			lines = append(lines, fset.PositionFor(first, false).Line)
		}
	}
	return lines, nil
}
