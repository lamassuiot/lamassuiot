package edition

import (
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const modulePath = "github.com/lamassuiot/lamassuiot/v4"

// eePrefix is the import path prefix of the Lamassu Enterprise code.
const eePrefix = modulePath + "/ee/"

// TestOSSBuildDoesNotDependOnEnterpriseCode enforces the ee/ boundary: the
// code outside ee/, and its tests, may import ee/ only from files built with
// -tags enterprise. Without the tag, no package outside ee/ may depend on it.
//
// Checking direct imports is enough: any dependency path from outside ee/
// into ee/ crosses the boundary at a package outside ee/ that imports ee/,
// and reporting that package points at the file to fix.
func TestOSSBuildDoesNotDependOnEnterpriseCode(t *testing.T) {
	root := moduleRoot(t)
	cmd := exec.Command("go", "list", "-test", "-f", "{{.ImportPath}}|{{join .Imports \",\"}}", "./...")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderrOf(err))
	}

	violations := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pkg, imports, _ := strings.Cut(line, "|")
		if isEnterprise(pkg) {
			continue
		}
		for _, imported := range strings.Split(imports, ",") {
			if strings.HasPrefix(imported, eePrefix) {
				violations[pkg] = append(violations[pkg], imported)
			}
		}
	}

	if len(violations) == 0 {
		return
	}
	pkgs := make([]string, 0, len(violations))
	for pkg := range violations {
		pkgs = append(pkgs, pkg)
	}
	sort.Strings(pkgs)
	var report strings.Builder
	for _, pkg := range pkgs {
		report.WriteString("\n  " + pkg + " -> " + strings.Join(violations[pkg], ", "))
	}
	t.Fatalf("packages outside ee/ import Lamassu Enterprise code without -tags enterprise; "+
		"import ee/ only from files with //go:build enterprise:%s", report.String())
}

// isEnterprise reports whether pkg, or the package a test variant belongs
// to ("p [p.test]", "p.test", "p_test [p.test]"), lives under ee/.
func isEnterprise(pkg string) bool {
	name, _, _ := strings.Cut(pkg, " ")
	return strings.HasPrefix(name+"/", eePrefix)
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	gomod := strings.TrimSpace(string(out))
	if gomod == "" || gomod == "/dev/null" {
		t.Fatal("not inside the Lamassu Go module")
	}
	return filepath.Dir(gomod)
}

func stderrOf(err error) string {
	if exitErr, ok := err.(*exec.ExitError); ok {
		return string(exitErr.Stderr)
	}
	return ""
}
