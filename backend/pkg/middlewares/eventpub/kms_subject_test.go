package eventpub

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
)

type kmsSubjectCapture struct{ subjects []string }

func (c *kmsSubjectCapture) PublishCloudEvent(ctx context.Context, _ any) {
	subject, _ := ctx.Value(core.LamassuContextKeyEventSubject).(string)
	c.subjects = append(c.subjects, subject)
}

// A key known by its UUID, its engine key name and an alias.
type kmsSubjectService struct{ services.KMSService }

var kmsSubjectKey = models.Key{ID: "4f1c2b9e-uuid", KeyID: "engine-key-name", Aliases: []string{"my-alias"}}

func (kmsSubjectService) key() *models.Key { k := kmsSubjectKey; return &k }
func (s kmsSubjectService) CreateKey(context.Context, services.CreateKeyInput) (*models.Key, error) {
	return s.key(), nil
}
func (s kmsSubjectService) ImportKey(context.Context, services.ImportKeyInput) (*models.Key, error) {
	return s.key(), nil
}
func (s kmsSubjectService) GetKey(context.Context, services.GetKeyInput) (*models.Key, error) {
	return s.key(), nil
}
func (s kmsSubjectService) UpdateKeyMetadata(context.Context, services.UpdateKeyMetadataInput) (*models.Key, error) {
	return s.key(), nil
}
func (s kmsSubjectService) UpdateKeyAliases(context.Context, services.UpdateKeyAliasesInput) (*models.Key, error) {
	return s.key(), nil
}
func (s kmsSubjectService) UpdateKeyName(context.Context, services.UpdateKeyNameInput) (*models.Key, error) {
	return s.key(), nil
}
func (s kmsSubjectService) UpdateKeyTags(context.Context, services.UpdateKeyTagsInput) (*models.Key, error) {
	return s.key(), nil
}

// KMS change events name the key by its UUID, as its audit records do, so both
// can be joined by subject whichever identifier the request used.
func TestKMSEventsNameTheKeyByItsUUID(t *testing.T) {
	ctx := context.Background()
	for name, call := range map[string]func(services.KMSService) error{
		"CreateKey": func(s services.KMSService) error { _, err := s.CreateKey(ctx, services.CreateKeyInput{}); return err },
		"ImportKey": func(s services.KMSService) error { _, err := s.ImportKey(ctx, services.ImportKeyInput{}); return err },
		"UpdateKeyMetadata": func(s services.KMSService) error {
			_, err := s.UpdateKeyMetadata(ctx, services.UpdateKeyMetadataInput{ID: "my-alias"})
			return err
		},
		"UpdateKeyAliases": func(s services.KMSService) error {
			_, err := s.UpdateKeyAliases(ctx, services.UpdateKeyAliasesInput{ID: "my-alias"})
			return err
		},
		"UpdateKeyName": func(s services.KMSService) error {
			_, err := s.UpdateKeyName(ctx, services.UpdateKeyNameInput{ID: "my-alias"})
			return err
		},
		"UpdateKeyTags": func(s services.KMSService) error {
			_, err := s.UpdateKeyTags(ctx, services.UpdateKeyTagsInput{ID: "my-alias"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			capture := &kmsSubjectCapture{}
			require.NoError(t, call(NewKMSEventBusPublisher(capture)(kmsSubjectService{})))
			require.Equal(t, []string{models.KMSKeySubject(kmsSubjectKey.ID)}, capture.subjects)
		})
	}
}
