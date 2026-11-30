package conformance

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv/kmipxml"
)

// CorpusDir is the vendored OASIS corpus, relative to this package.
const CorpusDir = "testdata/oasis/kmip-v2.1"

// Source is the part of the corpus a vector comes from.
type Source string

const (
	ProfilesMandatory Source = "profiles/mandatory"
	ProfilesOptional  Source = "profiles/optional"
	TestCases         Source = "testcases"
)

// Vector is one corpus file: a sequence of request and expected response messages.
type Vector struct {
	ID     string // file name without ".xml", e.g. "SKLC-M-1-21"
	Source Source
	Path   string
}

// Messages decodes the vector's request and response messages, symbols and corpus errata allowed.
func (v Vector) Messages() ([]*ttlv.Node, error) {
	f, err := os.Open(v.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	msgs, err := kmipxml.Decode(f, kmipxml.Options{AllowSymbols: true})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", v.ID, err)
	}
	return msgs, nil
}

// LoadCorpus lists the vectors under dir, sorted by ID.
func LoadCorpus(dir string) ([]Vector, error) {
	var vectors []Vector
	for _, src := range []Source{ProfilesMandatory, ProfilesOptional, TestCases} {
		root := filepath.Join(dir, filepath.FromSlash(string(src)))
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != root {
					return fmt.Errorf("unexpected directory %s in the corpus", path)
				}
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".xml") {
				return fmt.Errorf("unexpected file %s in the corpus", path)
			}
			vectors = append(vectors, Vector{ID: strings.TrimSuffix(name, ".xml"), Source: src, Path: path})
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("load corpus: %w", err)
		}
	}

	sort.Slice(vectors, func(i, j int) bool { return vectors[i].ID < vectors[j].ID })
	for i := 1; i < len(vectors); i++ {
		if vectors[i].ID == vectors[i-1].ID {
			return nil, fmt.Errorf("load corpus: vector %s appears twice", vectors[i].ID)
		}
	}
	return vectors, nil
}
