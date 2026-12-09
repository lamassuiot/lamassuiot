package services

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// memKMSRepo is an in-memory KMSKeysRepo with the semantics of the managed object tables (C2): rows by id, the public
// half of a pair not a row, unique names, one copy of a public key per engine.
type memKMSRepo struct {
	rows    map[string]*models.Key // REST rows by id
	legacy  map[string]string      // engine|old key_id -> object id
	updates int

	selectErr   error // returned by every select when set
	completeErr error // returned by CompletePair when set
	insertErr   error // returned by Insert when set

	objectErr    error                            // returned by SelectObject when set
	updateErr    error                            // returned by UpdateState when set
	objects      map[string]*models.ManagedObject // managed objects by id, derived from the rows on first use
	inUse        map[string]string                // object id -> holder, as kms.key_in_use would answer
	consumeCalls int
}

var _ storage.KMSKeysRepo = (*memKMSRepo)(nil)

func newMemKMSRepo() *memKMSRepo {
	return &memKMSRepo{rows: map[string]*models.Key{}, legacy: map[string]string{}, objects: map[string]*models.ManagedObject{},
		inUse: map[string]string{}}
}

func clone(k *models.Key) *models.Key {
	c := *k
	c.Aliases = slices.Clone(k.Aliases)
	c.Tags = slices.Clone(k.Tags)
	c.SetPKCS11URI()
	return &c
}

// add stores a row directly, as a migration would have: Active unless the row says otherwise.
func (r *memKMSRepo) add(k *models.Key) *models.Key {
	if k.State == "" {
		k.State = "Active"
	}
	if k.PublicKeyID == "" {
		k.PublicKeyID = k.ID
		if k.HasPrivateKey {
			k.PublicKeyID = uuid.NewString()
		}
	}
	r.rows[k.ID] = clone(k)
	return k
}

func (r *memKMSRepo) sorted() []*models.Key {
	out := make([]*models.Key, 0, len(r.rows))
	for _, k := range r.rows {
		out = append(out, clone(k))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EngineID+out[i].ID < out[j].EngineID+out[j].ID })
	return out
}

func (r *memKMSRepo) filter(keep func(*models.Key) bool) ([]*models.Key, error) {
	if r.selectErr != nil {
		return nil, r.selectErr
	}
	out := []*models.Key{}
	for _, k := range r.sorted() {
		if keep(k) {
			out = append(out, k)
		}
	}
	return out, nil
}

func (r *memKMSRepo) one(keep func(*models.Key) bool) (bool, *models.Key, error) {
	keys, err := r.filter(keep)
	if err != nil || len(keys) == 0 {
		return false, nil, err
	}
	return true, keys[0], nil
}

func (r *memKMSRepo) Count(context.Context) (int, error) { return len(r.rows), nil }
func (r *memKMSRepo) CountWithFilters(context.Context, *resources.QueryParameters) (int, error) {
	return len(r.rows), nil
}
func (r *memKMSRepo) CountByEngineWithFilters(_ context.Context, engineID string, _ *resources.QueryParameters) (int, error) {
	keys, _ := r.filter(func(k *models.Key) bool { return k.EngineID == engineID })
	return len(keys), nil
}
func (r *memKMSRepo) SelectAll(_ context.Context, req storage.StorageListRequest[models.Key]) (string, error) {
	for _, k := range r.sorted() {
		req.ApplyFunc(*k)
	}
	return "", nil
}
func (r *memKMSRepo) SelectExistsByID(_ context.Context, id string) (bool, *models.Key, error) {
	return r.one(func(k *models.Key) bool { return k.ID == strings.ToLower(id) })
}
func destroyed(k *models.Key) bool { return k.State == "Destroyed" } // compromised material stays (C3)

// SelectByDigest and SelectByEngineKeyID leave out destroyed keys, which no longer hold their material (C3).
func (r *memKMSRepo) SelectByDigest(_ context.Context, digest string) ([]*models.Key, error) {
	return r.filter(func(k *models.Key) bool { return k.Digest == digest && !destroyed(k) })
}
func (r *memKMSRepo) SelectByAlias(_ context.Context, alias string) ([]*models.Key, error) {
	return r.filter(func(k *models.Key) bool { return slices.Contains(k.Aliases, alias) })
}
func (r *memKMSRepo) SelectByLegacyID(_ context.Context, engineID, keyID string) (bool, *models.Key, error) {
	object, ok := r.legacy[engineID+"|"+keyID]
	if !ok {
		return false, nil, nil
	}
	return r.one(func(k *models.Key) bool { return (k.ID == object || k.PublicKeyID == object) && !destroyed(k) })
}
func (r *memKMSRepo) SelectByEngineKeyID(_ context.Context, engineID, engineKeyID string) (bool, *models.Key, error) {
	return r.one(func(k *models.Key) bool {
		return k.EngineID == engineID && k.EngineKeyID == engineKeyID && !destroyed(k)
	})
}
func (r *memKMSRepo) SelectExistsByName(_ context.Context, name string) (bool, *models.Key, error) {
	return r.one(func(k *models.Key) bool { return name != "" && k.Name == name })
}

func (r *memKMSRepo) checkUnique(k *models.Key, except string) error {
	for id, other := range r.rows {
		if id == except {
			continue
		}
		if k.Name != "" && other.Name == k.Name {
			return fmt.Errorf("%w: %s", errs.ErrKeyNameExists, k.Name)
		}
		if k.HasPrivateKey && other.HasPrivateKey && k.EngineID == other.EngineID && k.Digest == other.Digest && !destroyed(other) {
			return errs.ErrKeyAlreadyExists
		}
	}
	return nil
}

func (r *memKMSRepo) Insert(ctx context.Context, key *models.Key) (*models.Key, error) {
	created := key.CreationTS
	return r.InsertKey(ctx, storage.KeyCreation{Key: key, ObjectType: kmip.PrivateKey, ActivationDate: &created,
		UsageMask: 12289, PublicUsageMask: 2})
}

// InsertKey stores the row, and the managed objects when the creation is not the REST default (a symmetric key, a
// Pre-Active key, other masks, a public Name, usage limits).
func (r *memKMSRepo) InsertKey(_ context.Context, in storage.KeyCreation) (*models.Key, error) {
	if r.insertErr != nil {
		return nil, r.insertErr
	}
	key := in.Key
	if key.ID == "" {
		key.ID = uuid.NewString()
	}
	if key.CreationTS.IsZero() {
		key.CreationTS = time.Now()
	}
	state := "PreActive"
	if in.ActivationDate != nil && !in.ActivationDate.After(key.CreationTS) {
		state = "Active"
	}
	if in.ObjectType == kmip.SymmetricKey {
		key.PublicKeyID, key.PublicKey, key.Digest, key.HasPrivateKey = "", "", "", false
	}
	if err := r.checkUnique(key, ""); err != nil {
		return nil, err
	}
	if in.PublicName != "" {
		if _, taken := r.namedObject(in.PublicName); taken {
			return nil, fmt.Errorf("%w: %s", errs.ErrKeyNameExists, in.PublicName)
		}
	}
	var stored *models.Key
	if in.ObjectType == kmip.SymmetricKey {
		stored = clone(key)
		stored.ObjectType = "SymmetricKey"
	} else {
		stored = r.add(clone(key))
		stored.ObjectType = "PrivateKey"
		if !stored.HasPrivateKey {
			stored.ObjectType = "PublicKey"
		}
	}
	stored.State, stored.CryptographicUsageMask = state, in.UsageMask
	r.rows[stored.ID] = clone(stored)

	created := key.CreationTS
	switch {
	case in.ObjectType == kmip.SymmetricKey:
		r.objects[stored.ID] = &models.ManagedObject{ID: stored.ID, ObjectType: "SymmetricKey", EngineID: key.EngineID,
			EngineKeyID: key.EngineKeyID, State: state, Algorithm: key.Algorithm, Length: key.Size, UsageMask: in.UsageMask,
			Name: key.Name, Sensitive: true, AlwaysSensitive: true, NeverExtractable: true, InitialDate: &created,
			ActivationDate: in.ActivationDate, UsageLimits: in.UsageLimits, CryptographicParameters: in.Parameters,
			AlternativeNames: slices.Clone(key.Aliases), ObjectGroups: slices.Clone(key.Tags)}
	case stored.HasPrivateKey:
		priv, pub := r.object(stored.ID), r.object(stored.PublicKeyID)
		priv.State, priv.UsageMask, priv.ActivationDate, priv.UsageLimits = state, in.UsageMask, in.ActivationDate, in.UsageLimits
		pub.State, pub.UsageMask, pub.ActivationDate, pub.Name = state, in.PublicUsageMask, in.ActivationDate, in.PublicName
	}
	return clone(stored), nil
}

// namedObject returns the managed object with the name, if any: names are unique over every object (C2).
func (r *memKMSRepo) namedObject(name string) (*models.ManagedObject, bool) {
	for _, k := range r.rows {
		if k.Name == name {
			return r.object(k.ID), true
		}
	}
	for _, o := range r.objects {
		if o.Name == name {
			return o, true
		}
	}
	return nil, false
}

func (r *memKMSRepo) CompletePair(_ context.Context, publicKeyID string, private *models.Key) (*models.Key, error) {
	if r.completeErr != nil {
		return nil, r.completeErr
	}
	pub, ok := r.rows[publicKeyID]
	if !ok || pub.HasPrivateKey {
		return nil, errs.ErrKeyNotFound
	}
	pair := clone(pub)
	pair.ID, pair.PublicKeyID = private.ID, publicKeyID
	pair.EngineID, pair.EngineKeyID = private.EngineID, private.EngineKeyID
	pair.HasPrivateKey, pair.ObjectType = true, "PrivateKey"
	if pair.Name == "" {
		pair.Name = private.Name
	}
	if err := r.checkUnique(pair, publicKeyID); err != nil {
		return nil, err
	}
	delete(r.rows, publicKeyID)
	r.rows[pair.ID] = clone(pair)
	return clone(pair), nil
}

func (r *memKMSRepo) Update(_ context.Context, key *models.Key) (*models.Key, error) {
	if _, ok := r.rows[key.ID]; !ok {
		return nil, errs.ErrKeyNotFound
	}
	if err := r.checkUnique(key, key.ID); err != nil {
		return nil, err
	}
	r.updates++
	r.rows[key.ID] = clone(key)
	return clone(key), nil
}

// object returns the managed object id names, deriving it from its row the first time: the private object of a pair (or
// the public-only object) has the row's id, state and engine; the public half of a pair has PublicKeyID.
func (r *memKMSRepo) object(id string) *models.ManagedObject {
	id = strings.ToLower(id)
	if o, ok := r.objects[id]; ok {
		return o
	}
	for _, k := range r.rows {
		state := k.State
		if state == "" {
			state = "Active"
		}
		created := k.CreationTS
		switch {
		case k.ID == id && k.HasPrivateKey:
			r.objects[id] = &models.ManagedObject{ID: id, ObjectType: "PrivateKey", EngineID: k.EngineID, EngineKeyID: k.EngineKeyID,
				State: state, Algorithm: k.Algorithm, Length: k.Size, UsageMask: 12289, Name: k.Name, Digest: k.Digest,
				InitialDate: &created, Links: []kmip.Link{{Type: kmip.LinkPublicKey, LinkedObjectID: k.PublicKeyID}},
				AlternativeNames: slices.Clone(k.Aliases), ObjectGroups: slices.Clone(k.Tags)}
		case k.PublicKeyID == id:
			o := &models.ManagedObject{ID: id, ObjectType: "PublicKey", State: state, Algorithm: k.Algorithm, Length: k.Size,
				UsageMask: 2, Digest: k.Digest, InitialDate: &created}
			if k.HasPrivateKey {
				o.Links = []kmip.Link{{Type: kmip.LinkPrivateKey, LinkedObjectID: k.ID}}
			} else {
				o.Name, o.AlternativeNames, o.ObjectGroups = k.Name, slices.Clone(k.Aliases), slices.Clone(k.Tags)
			}
			r.objects[id] = o
		default:
			continue
		}
		return r.objects[id]
	}
	return nil
}

func (r *memKMSRepo) SelectObject(_ context.Context, id string) (bool, *models.ManagedObject, error) {
	if r.selectErr != nil {
		return false, nil, r.selectErr
	}
	if r.objectErr != nil {
		return false, nil, r.objectErr
	}
	o := r.object(id)
	if o == nil {
		return false, nil, nil
	}
	c := *o
	return true, &c, nil
}

func (r *memKMSRepo) SelectExistsByObjectID(_ context.Context, id string) (bool, *models.Key, error) {
	return r.one(func(k *models.Key) bool { return k.ID == strings.ToLower(id) || k.PublicKeyID == strings.ToLower(id) })
}

func (r *memKMSRepo) UpdateState(_ context.Context, changes []storage.StateChange, opts storage.UpdateStateOptions, fn func() error) error {
	if r.updateErr != nil {
		return r.updateErr
	}
	if opts.RefuseInUse {
		for _, c := range changes {
			ids := []string{c.Object.ID}
			for _, l := range r.object(c.Object.ID).Links {
				ids = append(ids, l.LinkedObjectID)
			}
			for _, id := range ids {
				if holder, ok := r.inUse[id]; ok {
					return fmt.Errorf("%w: %s still uses it", errs.ErrKeyInUse, holder)
				}
			}
		}
	}
	next := map[string]*models.ManagedObject{}
	for _, c := range changes {
		stored := r.object(c.Object.ID)
		if stored == nil || stored.State != c.From {
			return fmt.Errorf("%w: %s", errs.ErrKeyStateChanged, c.Object.ID)
		}
		o := *stored
		o.State, o.RevocationReason, o.UsageMask = c.Object.State, c.Object.RevocationReason, stored.UsageMask&c.Object.UsageMask
		o.ActivationDate, o.DeactivationDate, o.DestroyDate = c.Object.ActivationDate, c.Object.DeactivationDate, c.Object.DestroyDate
		o.CompromiseOccurrenceDate, o.CompromiseDate, o.LastChangeDate = c.Object.CompromiseOccurrenceDate, c.Object.CompromiseDate, c.Object.LastChangeDate
		next[o.ID] = &o
	}
	if fn != nil {
		if err := fn(); err != nil {
			return err
		}
	}
	for id, o := range next {
		r.objects[id] = o
		if row, ok := r.rows[id]; ok {
			row.State, row.CryptographicUsageMask = o.State, o.UsageMask
		}
	}
	return nil
}

func (r *memKMSRepo) ConsumeUsage(_ context.Context, id string, consume func(*models.ManagedObject) (*kmip.UsageLimits, error)) error {
	r.consumeCalls++
	o := r.object(id)
	if o == nil {
		return errs.ErrKeyNotFound
	}
	c := *o
	limits, err := consume(&c)
	if err != nil {
		return err
	}
	o.UsageLimits = limits
	return nil
}

// newTestKMSWith builds a KMS over repo with the given engines; the first one is the default.
func newTestKMSWith(t *testing.T, repo *memKMSRepo, engines ...namedEngine) services.KMSService {
	t.Helper()
	return newTestKMSWithPolicy(t, repo, cryptopolicy.Policy{}, engines...)
}

func newTestKMSWithPolicy(t *testing.T, repo *memKMSRepo, policy cryptopolicy.Policy, engines ...namedEngine) services.KMSService {
	t.Helper()
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	byID := map[string]*Engine{}
	for i, e := range engines {
		byID[e.id] = &Engine{Default: i == 0, Service: e.engine}
	}
	svc, err := NewKMSService(KMSServiceBuilder{Logger: logrus.NewEntry(logger), CryptoEngines: byID, KMSStorage: repo, Policy: policy})
	require.NoError(t, err)
	return svc
}

type namedEngine struct {
	id     string
	engine cryptoengines.CryptoEngine
}

// storedPublicKey returns the public key as the KMS stores it, and its digest.
func storedPublicKey(t *testing.T, key crypto.Signer) (string, string) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), chelpers.SPKIDigest(der)
}
