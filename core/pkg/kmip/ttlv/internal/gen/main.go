// Command gen writes core/pkg/kmip/ttlv/tables_gen.go from the KMIP 2.1 Specification: the tag table (§11.56), every
// enumeration (§11) and the bit masks (§12), with names normalized per Profiles 2.1 §5.4.1.1.
//
// The Specification is downloaded from specURL (or read with -spec) and must match specSHA256, so the output only
// changes when this generator does. Run it with `go generate ./core/pkg/kmip/ttlv/`.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"go/format"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"time"
)

const (
	specURL    = "https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html"
	specSHA256 = "04f3d342040d0d3c57b71168b9dec2d3db13ebac2b48e95ecb91fdd9d3dec8e9"
)

// Counts of the 2.1 Specification, before overrides. A parsing change that loses or invents rows fails generation.
const (
	wantTags        = 354
	wantEnums       = 63
	wantEnumValues  = 644
	wantUsageMask   = 16
	wantStorageMask = 14
	wantStatusMask  = 3
)

// tagEnumerationOverrides maps tags whose enumeration is not the homonymous one.
var tagEnumerationOverrides = map[string]string{
	"AttributeReference":            "Tag", // its values are tag names
	"MaskGeneratorHashingAlgorithm": "HashingAlgorithm",
}

func main() {
	specFile := flag.String("spec", "", "read the Specification from this file instead of downloading it")
	out := flag.String("out", "tables_gen.go", "output file")
	flag.Parse()

	doc, err := readSpec(*specFile)
	if err != nil {
		log.Fatal(err)
	}
	spec, err := parseSpec(doc)
	if err != nil {
		log.Fatal(err)
	}
	if err := checkCounts(spec); err != nil {
		log.Fatal(err)
	}
	if err := applyOverrides(spec); err != nil {
		log.Fatal(err)
	}
	src, err := render(spec)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, src, 0o644); err != nil {
		log.Fatal(err)
	}
}

func readSpec(file string) ([]byte, error) {
	var doc []byte
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		doc = b
	} else {
		client := &http.Client{Timeout: 2 * time.Minute}
		resp, err := client.Get(specURL)
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", specURL, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("download %s: %s", specURL, resp.Status)
		}
		if doc, err = io.ReadAll(resp.Body); err != nil {
			return nil, fmt.Errorf("download %s: %w", specURL, err)
		}
	}
	sum := sha256.Sum256(doc)
	if got := hex.EncodeToString(sum[:]); got != specSHA256 {
		return nil, fmt.Errorf("specification SHA-256 is %s, want %s", got, specSHA256)
	}
	return doc, nil
}

func checkCounts(spec *specTables) error {
	values := 0
	for _, name := range spec.EnumOrder {
		values += len(spec.Enums[name])
	}
	got := []int{len(spec.Tags), len(spec.EnumOrder), values,
		len(spec.Masks["CryptographicUsageMask"]), len(spec.Masks["ProtectionStorageMask"]), len(spec.Masks["StorageStatusMask"])}
	want := []int{wantTags, wantEnums, wantEnumValues, wantUsageMask, wantStorageMask, wantStatusMask}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		return fmt.Errorf("specification counts [tags enums values usage storage status] = %v, want %v", got, want)
	}
	return nil
}

// applyOverrides fixes the Specification's errata (CT design, "Spec and corpus errata").
func applyOverrides(spec *specTables) error {
	mg := spec.Enums["MaskGenerator"]
	fixed := false
	for i := range mg {
		if mg[i].Name == "MFG1" { // typo in §11.30
			mg[i].Name = "MGF1"
			fixed = true
		}
	}
	if !fixed {
		return fmt.Errorf("MaskGenerator has no MFG1 to fix")
	}

	// §11.38 and §11.39 define their values by reference to PKCS#11; only those the corpus uses are listed.
	for name, values := range map[string][]entry{
		"PKCS_11Function":   {{"C_Initialize", 1}, {"C_Finalize", 2}, {"C_GetInfo", 3}}, // 1-based offset in CK_FUNCTION_LIST_3_0
		"PKCS_11ReturnCode": {{"OK", 0}},                                                // CKR_OK
	} {
		if len(spec.Enums[name]) != 0 {
			return fmt.Errorf("%s now has a value table; drop its override", name)
		}
		spec.Enums[name] = values
	}
	return nil
}

func render(spec *specTables) ([]byte, error) {
	tagByName := map[string]uint32{}
	for _, t := range spec.Tags {
		if _, dup := tagByName[t.Name]; dup {
			return nil, fmt.Errorf("tag %s appears twice", t.Name)
		}
		tagByName[t.Name] = t.Value
	}
	for name, values := range spec.Enums {
		if err := unique(name, values); err != nil {
			return nil, err
		}
	}
	for name, values := range spec.Masks {
		if err := unique(name, values); err != nil {
			return nil, err
		}
	}

	tagEnum := map[string]string{} // tag name → enumeration name
	for _, name := range spec.EnumOrder {
		if _, ok := tagByName[name]; ok {
			tagEnum[name] = name
		}
	}
	for tag, enum := range tagEnumerationOverrides {
		if _, ok := tagByName[tag]; !ok {
			return nil, fmt.Errorf("override for unknown tag %s", tag)
		}
		if _, ok := spec.Enums[enum]; !ok && enum != "Tag" {
			return nil, fmt.Errorf("override to unknown enumeration %s", enum)
		}
		tagEnum[tag] = enum
	}
	for mask := range spec.Masks {
		if _, ok := tagByName[mask]; !ok {
			return nil, fmt.Errorf("mask %s is not a tag", mask)
		}
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, "// Code generated by internal/gen from the KMIP 2.1 Specification (SHA-256 %s); DO NOT EDIT.\n\n", specSHA256)
	b.WriteString("package ttlv\n\n")

	b.WriteString("// Tags of the KMIP 2.1 Specification (§11.56).\nconst (\n")
	for _, t := range spec.Tags {
		fmt.Fprintf(&b, "\tTag%s Tag = 0x%06x\n", t.Name, t.Value)
	}
	b.WriteString(")\n\n")

	b.WriteString("var tagNames = map[Tag]string{\n")
	for _, t := range spec.Tags {
		fmt.Fprintf(&b, "\tTag%s: %q,\n", t.Name, t.Name)
	}
	b.WriteString("}\n\n")

	b.WriteString("// enumerations are the §11 tables by normalized enumeration name, in the order of the Specification.\n")
	b.WriteString("var enumerations = map[string][]named{\n")
	for _, name := range spec.EnumOrder {
		fmt.Fprintf(&b, "\t%q: {", name)
		for _, e := range spec.Enums[name] {
			fmt.Fprintf(&b, "{%q, 0x%08x}, ", e.Name, e.Value)
		}
		b.WriteString("},\n")
	}
	b.WriteString("}\n\n")

	b.WriteString("// tagEnumeration maps a tag of type Enumeration to the name of its table (\"Tag\" is the tag table itself).\n")
	b.WriteString("var tagEnumeration = map[Tag]string{\n")
	for _, tag := range sortedKeys(tagEnum) {
		fmt.Fprintf(&b, "\tTag%s: %q,\n", tag, tagEnum[tag])
	}
	b.WriteString("}\n\n")

	b.WriteString("// masks are the §12 bit masks by tag.\nvar masks = map[Tag][]named{\n")
	for _, name := range sortedKeys(spec.Masks) {
		fmt.Fprintf(&b, "\tTag%s: {", name)
		for _, e := range spec.Masks[name] {
			fmt.Fprintf(&b, "{%q, 0x%08x}, ", e.Name, e.Value)
		}
		b.WriteString("},\n")
	}
	b.WriteString("}\n")

	return format.Source(b.Bytes())
}

func unique(table string, values []entry) error {
	names := map[string]bool{}
	vals := map[uint32]bool{}
	for _, e := range values {
		if names[e.Name] || vals[e.Value] {
			return fmt.Errorf("%s: duplicate %s / 0x%08x", table, e.Name, e.Value)
		}
		names[e.Name], vals[e.Value] = true, true
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
