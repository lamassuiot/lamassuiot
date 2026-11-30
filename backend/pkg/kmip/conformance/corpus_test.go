package conformance

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var sourceRow = regexp.MustCompile(`^\| (\S+\.xml) \| ([0-9a-f]{64}) \|$`)

// The corpus is vendored unmodified: every file matches the SHA-256 recorded in SOURCE.md, and every file is recorded.
func TestCorpusIntegrity(t *testing.T) {
	f, err := os.Open(filepath.Join(CorpusDir, "SOURCE.md"))
	require.NoError(t, err)
	defer f.Close()

	recorded := map[string]string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if m := sourceRow.FindStringSubmatch(scanner.Text()); m != nil {
			recorded[m[1]] = m[2]
		}
	}
	require.NoError(t, scanner.Err())

	perSource := map[string]int{}
	err = filepath.WalkDir(CorpusDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".xml") {
			return err
		}
		rel, err := filepath.Rel(CorpusDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		want, ok := recorded[rel]
		if !assert.True(t, ok, "%s is not recorded in SOURCE.md", rel) {
			return nil
		}
		delete(recorded, rel)

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		assert.Equal(t, want, hex.EncodeToString(sum[:]), "%s was modified", rel)
		perSource[filepath.ToSlash(filepath.Dir(rel))]++
		return nil
	})
	require.NoError(t, err)

	assert.Empty(t, recorded, "files recorded in SOURCE.md but missing")
	assert.Equal(t, map[string]int{"profiles/mandatory": 86, "profiles/optional": 7, "testcases": 110}, perSource)
}

func TestLoadCorpus(t *testing.T) {
	vectors, err := LoadCorpus(CorpusDir)
	require.NoError(t, err)
	require.Len(t, vectors, 203)

	byID := map[string]Vector{}
	for i, v := range vectors {
		if i > 0 {
			assert.Less(t, vectors[i-1].ID, v.ID, "vectors are sorted by ID")
		}
		byID[v.ID] = v
	}

	assert.Equal(t, ProfilesMandatory, byID["SKLC-M-1-21"].Source)
	assert.Equal(t, ProfilesOptional, byID["SKLC-O-1-21"].Source)
	assert.Equal(t, TestCases, byID["TC-PING-1-21"].Source)
	assert.Equal(t, filepath.Join(CorpusDir, "testcases", "TC-PING-1-21.xml"), byID["TC-PING-1-21"].Path)
}
