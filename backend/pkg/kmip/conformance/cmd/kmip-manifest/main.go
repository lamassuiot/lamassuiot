// Command kmip-manifest inspects and checks the KMIP conformance manifest.
//
//	go run ./backend/pkg/kmip/conformance/cmd/kmip-manifest          # needs not covered, per vector
//	go run ./backend/pkg/kmip/conformance/cmd/kmip-manifest -check   # the TestManifest rules; exit 1 on errors
//	go run ./backend/pkg/kmip/conformance/cmd/kmip-manifest -init    # write the first manifest.yaml and scope.yaml
//
// It never changes the status of an existing entry.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/conformance"
)

func main() {
	dir := flag.String("dir", "backend/pkg/kmip/conformance", "conformance package directory")
	initFlag := flag.Bool("init", false, "write the first manifest.yaml and scope.yaml")
	force := flag.Bool("force", false, "with -init, overwrite existing files")
	check := flag.Bool("check", false, "check the manifest rules")
	flag.Parse()

	if err := run(*dir, *initFlag, *force, *check); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(dir string, initFlag, force, check bool) error {
	vectors, err := conformance.LoadVectors(filepath.Join(dir, conformance.CorpusDir))
	if err != nil {
		return err
	}
	manifestPath := filepath.Join(dir, conformance.ManifestFile)
	scopePath := filepath.Join(dir, conformance.ScopeFile)

	switch {
	case initFlag:
		for _, p := range []string{manifestPath, scopePath} {
			if _, err := os.Stat(p); err == nil && !force {
				return fmt.Errorf("%s exists; use -force to overwrite it", p)
			}
		}
		entries, scope := conformance.InitialManifest(vectors)
		if err := conformance.WriteYAML(scopePath, scopeHeader, scope); err != nil {
			return err
		}
		if err := conformance.WriteYAML(manifestPath, manifestHeader, entries); err != nil {
			return err
		}
		fmt.Printf("wrote %s (%d entries) and %s (%d codes)\n", manifestPath, len(entries), scopePath, len(scope))
		return nil

	case check:
		entries, err := conformance.LoadManifest(manifestPath)
		if err != nil {
			return err
		}
		scope, err := conformance.LoadScope(scopePath)
		if err != nil {
			return err
		}
		errs := conformance.CheckManifest(entries, vectors, scope, conformance.Capabilities{})
		for _, e := range errs {
			fmt.Fprintln(os.Stderr, e)
		}
		if len(errs) > 0 {
			return fmt.Errorf("%d manifest errors", len(errs))
		}
		fmt.Printf("manifest ok: %d entries\n", len(entries))
		return nil

	default:
		for _, v := range vectors {
			missing := conformance.Capabilities{}.Missing(v.Needs)
			fmt.Printf("%s: %s\n", v.ID, strings.Join(missing, " "))
		}
		return nil
	}
}

const manifestHeader = `# KMIP 2.1 conformance manifest: one entry per OASIS vector (CT design, "Manifest").
# status: pass | xfail (with planned: <phase> or blocked_by: [<out-of-scope needs>]). Needs are computed from the
# vector, not stored. A phase flips the entries it unlocks; an xfail vector that passes fails CI.
`

const scopeHeader = `# Needs that are out of scope by design, with the reason from the high-level design (Non-goals, Decisions).
# Widening the scope means removing codes here and moving the affected manifest entries to planned.
`
