package upgradecheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	mhelper "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/migrations/helpers"
	"gorm.io/gorm"
)

const kmsManagedObjectsMigration = "kms/20261201100000_managed_objects"

// KMSChecks reports, on a 3.8 database, the conditions under which the kms C2 migration (managed objects) aborts: K1 to
// K4 of the C2 design. The checks compute once, from the 3.8 data, what reaches kms_keys: its rows and the keys of the
// CAs that ca-to-kms-migration registers; the checks of one call share it, so call KMSChecks once per run. A key is named
// as the migration names it, "(engine <engine>, key <key_id>)": its id does not exist yet. Two checks only warn: the
// names the migration changes and the aliases it drops.
func KMSChecks() []Check {
	covers := []string{kmsManagedObjectsMigration}
	keys := &sharedKMSKeys{}
	return []Check{
		{Name: "kms public keys", Covers: covers, Run: keys.check(publicKeyProblems)},
		{Name: "kms engine ids", Covers: covers, Run: keys.check(engineProblems)},
		{Name: "kms shared aliases", Covers: covers, Run: keys.check(sharedAliasProblems)},
		{Name: "kms shared names", Covers: covers, Run: keys.check(sharedNameProblems)},
		{Name: "kms renamed keys", Covers: covers, Warning: true, Run: keys.check(renamedKeyWarnings)},
		{Name: "kms pkcs11 aliases", Covers: covers, Warning: true, Run: keys.check(pkcs11AliasWarnings)},
	}
}

// loadKeysReachingC2 reads the keys the checks look at; tests count its calls.
var loadKeysReachingC2 = keysReachingC2

// kmsKey is a row of kms_keys, read from 3.8 data or computed for a key ca-to-kms-migration registers.
type kmsKey struct {
	KeyID         string
	EngineID      string
	Name          string
	Algorithm     string
	Size          int
	PublicKey     string
	HasPrivateKey bool
	Aliases       []string
	Created       time.Time
	digest        string
	generated     bool // the name is one Lamassu generated (C2, "Names")
	badAliases    bool // the aliases are not a JSON array of strings
}

func (k kmsKey) String() string {
	return fmt.Sprintf("(engine %s, key %s)", k.EngineID, k.KeyID)
}

type kmsProblems func(keys []kmsKey) []string

// sharedKMSKeys reads the keys once for the checks of one KMSChecks call.
type sharedKMSKeys struct {
	once sync.Once
	keys []kmsKey
	err  error
}

func (s *sharedKMSKeys) check(problems kmsProblems) func(ctx context.Context, env *Env) ([]string, error) {
	return func(ctx context.Context, env *Env) ([]string, error) {
		s.once.Do(func() {
			db, err := env.Schema("kms")
			if err != nil {
				s.err = err
				return
			}
			s.keys, s.err = loadKeysReachingC2(db.WithContext(ctx))
		})
		if s.err != nil {
			return nil, s.err
		}
		found := problems(s.keys)
		if found == nil {
			found = []string{}
		}
		return found, nil
	}
}

// keysReachingC2 returns the rows the kms C2 migration converts: the kms_keys rows of 3.8 and the keys of the CAs that
// ca-to-kms-migration registers, which runs first. The keys of the certificates of deleted CAs that ca/20261030120000
// registers have the public key only: their names count as generated, so they never abort the migration.
func keysReachingC2(db *gorm.DB) ([]kmsKey, error) {
	var rows []struct {
		KeyID, EngineID, Name, Algorithm, PublicKey, Aliases string
		Size                                                 int
		HasPrivateKey                                        bool
		CreationTS                                           *time.Time
	}
	if err := db.Raw(`SELECT COALESCE(key_id, '') AS key_id, COALESCE(engine_id, '') AS engine_id, COALESCE(name, '') AS name,
			COALESCE(algorithm, '') AS algorithm, COALESCE(size, 0) AS size, COALESCE(public_key, '') AS public_key,
			COALESCE(has_private_key, true) AS has_private_key,
			COALESCE(aliases, '[]'::jsonb)::text AS aliases, creation_ts
		FROM kms.kms_keys ORDER BY engine_id, key_id`).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read kms keys: %w", err)
	}

	caKeys, err := caKeysToRegister(db)
	if err != nil {
		return nil, err
	}

	keys := []kmsKey{}
	held := map[string]bool{} // engine|key_id and engine|digest of the stored keys
	for _, r := range rows {
		k := kmsKey{KeyID: r.KeyID, EngineID: r.EngineID, Name: r.Name, Algorithm: r.Algorithm, Size: r.Size,
			PublicKey: r.PublicKey, HasPrivateKey: r.HasPrivateKey}
		if r.CreationTS != nil {
			k.Created = *r.CreationTS
		}
		if err := json.Unmarshal([]byte(r.Aliases), &k.Aliases); err != nil {
			// The C2 migration reads the aliases as a JSON array of strings and stops on anything else (PR review F10).
			k.Aliases, k.badAliases = nil, true
		}
		// The key identity migration drops the aliases shaped like an id or a digest before C2 reads them.
		k.Aliases = slices.DeleteFunc(k.Aliases, func(a string) bool { return chelpers.IsKeyUUID(a) || chelpers.IsKeyDigest(a) })
		if d, err := chelpers.StoredPublicKeyDigest(r.PublicKey); err == nil {
			k.digest = d
			held[k.EngineID+"|"+d] = true
		}
		held[k.EngineID+"|"+k.KeyID] = true
		k.generated = chelpers.IsGeneratedKeyName(k.Name) || !k.HasPrivateKey
		keys = append(keys, k)
	}

	// ca-to-kms-migration registers, once per engine and public key, the key of each CA it finds missing, under the SKI.
	for _, k := range caKeys {
		if held[k.EngineID+"|"+k.KeyID] || held[k.EngineID+"|"+k.digest] {
			continue
		}
		held[k.EngineID+"|"+k.KeyID], held[k.EngineID+"|"+k.digest] = true, true
		keys = append(keys, k)
	}

	// A name is also generated when it is the CN or the serial of a certificate of the key, as the 3.8 tool named the
	// keys it registered. Only the names several keys share need it, so only their certificates are read.
	shared := []string{}
	for name := range nameGroups(keys) {
		shared = append(shared, name)
	}
	if len(shared) > 0 {
		certNames, err := certificateNamesOf(db, shared)
		if err != nil {
			return nil, err
		}
		for i := range keys {
			keys[i].generated = keys[i].generated || certNames[keys[i].digest][keys[i].Name]
		}
	}
	return keys, nil
}

// certificateNamesOf maps the digest of the public key of each certificate whose CN or serial is one of names to that
// CN and serial.
func certificateNamesOf(db *gorm.DB, names []string) (map[string]map[string]bool, error) {
	var certs []struct{ SerialNumber, CommonName, Certificate string }
	if err := db.Raw(`SELECT serial_number, COALESCE(subject_common_name, '') AS common_name, COALESCE(certificate, '') AS certificate
		FROM ca.certificates WHERE subject_common_name IN ? OR serial_number IN ?`, names, names).Scan(&certs).Error; err != nil {
		return nil, fmt.Errorf("read certificates: %w", err)
	}
	result := map[string]map[string]bool{}
	for _, c := range certs {
		cert, err := mhelper.DecodeCertificate(c.Certificate)
		if err != nil {
			continue
		}
		digest, err := chelpers.PublicKeyDigest(cert.PublicKey)
		if err != nil {
			continue
		}
		if result[digest] == nil {
			result[digest] = map[string]bool{}
		}
		result[digest][c.SerialNumber] = true
		if c.CommonName != "" {
			result[digest][c.CommonName] = true
		}
	}
	return result, nil
}

// caKeysToRegister returns the keys of the CAs that ca-to-kms-migration registers: CA certificates only, of the types
// whose key the KMS holds, with an engine and an SKI.
func caKeysToRegister(db *gorm.DB) ([]kmsKey, error) {
	var certs []struct {
		Certificate, EngineID, SubjectKeyID string
		ValidFrom                           time.Time
	}
	if err := db.Raw(`SELECT COALESCE(c.certificate, '') AS certificate, c.engine_id, c.subject_key_id, c.valid_from
		FROM ca.certificates c JOIN ca.ca_certificates a ON a.serial_number = c.serial_number
		WHERE COALESCE(c.engine_id, '') <> '' AND COALESCE(c.subject_key_id, '') <> ''
		  AND c."type" IN ('MANAGED', 'IMPORTED_WITH_KEY')
		ORDER BY c.serial_number`).Scan(&certs).Error; err != nil {
		return nil, fmt.Errorf("read CA certificates: %w", err)
	}

	caKeys := []kmsKey{}
	for _, c := range certs {
		cert, err := mhelper.DecodeCertificate(c.Certificate)
		if err != nil {
			continue
		}
		digest, err := chelpers.PublicKeyDigest(cert.PublicKey)
		if err != nil {
			continue
		}
		algorithm, size := keySpec(cert.PublicKey)
		spki, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if algorithm == "" || err != nil {
			continue
		}
		caKeys = append(caKeys, kmsKey{KeyID: c.SubjectKeyID, EngineID: c.EngineID, digest: digest, HasPrivateKey: true,
			PublicKey: base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
			Name:      fmt.Sprintf("Key For CA CN=%s (imported)", cert.Subject.CommonName), Algorithm: algorithm, Size: size,
			Created: c.ValidFrom, generated: true})
	}
	// The tool walks the SKIs in order, so the first one of a public key names it.
	sort.SliceStable(caKeys, func(i, j int) bool { return caKeys[i].KeyID < caKeys[j].KeyID })
	return caKeys, nil
}

func keySpec(pub any) (string, int) {
	switch p := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", p.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", p.Params().BitSize
	}
	return "", 0
}

// publicKeyProblems is K1: a public key that does not decode as RSA or ECDSA, or disagrees with the algorithm and size
// of its row.
func publicKeyProblems(keys []kmsKey) []string {
	var problems []string
	for _, k := range keys {
		if err := checkStoredPublicKey(k); err != nil {
			problems = append(problems, fmt.Sprintf("key %s: %s: fix or remove the key before upgrading", k, err))
		}
	}
	return problems
}

func checkStoredPublicKey(k kmsKey) error {
	der, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil {
		return errors.New("the public key is not base64")
	}
	block, _ := pem.Decode(der)
	if block == nil {
		return errors.New("the public key is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("the public key does not decode: %w", err)
	}
	algorithm, size := keySpec(pub)
	switch {
	case algorithm == "":
		return fmt.Errorf("the public key is a %T, not RSA or ECDSA", pub)
	case algorithm != k.Algorithm || size != k.Size:
		return fmt.Errorf("the public key is %s %d, the row says %s %d", algorithm, size, k.Algorithm, k.Size)
	}
	return nil
}

// engineProblems is K2: a key without engine.
func engineProblems(keys []kmsKey) []string {
	var problems []string
	for _, k := range keys {
		if strings.TrimSpace(k.EngineID) == "" {
			problems = append(problems, fmt.Sprintf("key %s has no engine: set the engine that holds it, or remove the key, before upgrading", k.KeyID))
		}
	}
	return problems
}

// sharedAliasProblems is K3: an alias that several keys have. Aliases shaped like a pkcs11 URI are dropped (W1).
func sharedAliasProblems(keys []kmsKey) []string {
	var problems []string
	for _, k := range keys {
		if k.badAliases {
			problems = append(problems, fmt.Sprintf("key %s: its aliases are not a JSON array of strings: fix them before upgrading", k))
		}
	}
	owners := map[string][]string{}
	for _, k := range keys {
		for _, a := range k.Aliases {
			if !strings.HasPrefix(a, "pkcs11:") && !slices.Contains(owners[a], k.String()) {
				owners[a] = append(owners[a], k.String())
			}
		}
	}
	for _, alias := range slices.Sorted(maps.Keys(owners)) {
		if len(owners[alias]) > 1 {
			problems = append(problems, fmt.Sprintf("alias %q is shared by keys %s: give each key its own alias before upgrading",
				alias, strings.Join(owners[alias], ", ")))
		}
	}
	return problems
}

// nameGroups returns the keys of each name that several keys share.
func nameGroups(keys []kmsKey) map[string][]kmsKey {
	groups := map[string][]kmsKey{}
	for _, k := range keys {
		if k.Name != "" {
			groups[k.Name] = append(groups[k.Name], k)
		}
	}
	for name, group := range groups {
		if len(group) < 2 {
			delete(groups, name)
		}
	}
	return groups
}

// sharedNameProblems is K4: a name that two or more keys have whose names a person set.
func sharedNameProblems(keys []kmsKey) []string {
	groups := nameGroups(keys)
	var problems []string
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		var people []string
		for _, k := range groups[name] {
			if !k.generated {
				people = append(people, k.String())
			}
		}
		if len(people) > 1 {
			problems = append(problems, fmt.Sprintf("key name %q is shared by keys %s: key names are unique, rename them before upgrading",
				name, strings.Join(people, ", ")))
		}
	}
	return problems
}

// renamedKeyWarnings lists the keys the migration renames: in a group of keys that share a name, the key whose name a
// person set keeps it, or else the oldest key; the others get the suffix of their id.
func renamedKeyWarnings(keys []kmsKey) []string {
	groups := nameGroups(keys)
	var warnings []string
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		var people, machine []kmsKey
		for _, k := range groups[name] {
			if k.generated {
				machine = append(machine, k)
			} else {
				people = append(people, k)
			}
		}
		if len(people) > 1 {
			continue // K4
		}
		sort.SliceStable(machine, func(i, j int) bool { return machine[i].Created.Before(machine[j].Created) })
		if len(people) == 0 && len(machine) > 1 && machine[0].Created.Equal(machine[1].Created) {
			// The migration breaks the tie with the id it assigns during the upgrade (gen_random_uuid()): the keeper
			// cannot be named before (PR review F11).
			all := make([]string, len(machine))
			for i, k := range machine {
				all[i] = k.String()
			}
			warnings = append(warnings, fmt.Sprintf("key name %q is shared by keys %s, created at the same time: one keeps it, chosen by the id the upgrade gives it; the others are renamed %q followed by the first 8 characters of their id",
				name, strings.Join(all, ", "), name+" · "))
			continue
		}
		keeper := ""
		switch {
		case len(people) == 1:
			keeper = people[0].String()
		default:
			keeper, machine = machine[0].String(), machine[1:]
		}
		renamed := make([]string, len(machine))
		for i, k := range machine {
			renamed[i] = k.String()
		}
		warnings = append(warnings, fmt.Sprintf("key name %q is shared: key %s keeps it; keys %s are renamed %q followed by the first 8 characters of their id",
			name, keeper, strings.Join(renamed, ", "), name+" · "))
	}
	return warnings
}

// pkcs11AliasWarnings is W1: aliases shaped like a pkcs11 URI, which the migration drops.
func pkcs11AliasWarnings(keys []kmsKey) []string {
	var warnings []string
	for _, k := range keys {
		for _, a := range k.Aliases {
			if strings.HasPrefix(a, "pkcs11:") {
				warnings = append(warnings, fmt.Sprintf("alias %q of key %s has the shape of a pkcs11 URI: the upgrade removes it", a, k))
			}
		}
	}
	return warnings
}
