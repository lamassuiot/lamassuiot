package conformance

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The harness, its symbols and its authorization-free target stay out of production code.
func TestNoProductionImport(t *testing.T) {
	root, err := moduleRoot()
	require.NoError(t, err)
	importers, err := productionImporters(root)
	require.NoError(t, err)
	assert.Empty(t, importers)
}

func TestProductionImportersDetects(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	imp := "package x\nimport _ \"" + conformanceImportPath + "\"\n"
	write("go.mod", "module example\n")
	write("backend/pkg/kms/bad.go", imp)
	write("backend/pkg/kms/bad_test.go", imp)                   // tests may import it
	write("backend/pkg/kmip/conformance/cmd/tool/main.go", imp) // so may the harness' own tools
	write("backend/pkg/kms/testdata/fixture.go", imp)           // and fixtures are not code

	importers, err := productionImporters(root)
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join("backend", "pkg", "kms", "bad.go")}, importers)
}
