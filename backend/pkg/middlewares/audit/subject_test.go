package auditpub

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"reflect"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core"
	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// subjectCase calls an audited method with args (after the context) on a
// service whose next layer returns ret, and expects the audit record to be
// about want.
type subjectCase struct {
	name   string
	method string
	args   []any
	ret    []any
	want   string
}

// assertAuditSubjects checks the subject of the audit record of each case. The
// context already carries the subject of an enclosing operation: an audit
// record names its own resource rather than inheriting it.
func assertAuditSubjects(t *testing.T, build func(*captureAudit) (any, *mock.Mock), cases []subjectCase) {
	t.Helper()
	for _, tc := range cases {
		cases = append(cases, withoutID(tc))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &captureAudit{}
			svc, next := build(c)
			matchers := make([]any, len(tc.args)+1)
			for i := range matchers {
				matchers[i] = mock.Anything
			}
			next.On(tc.method, matchers...).Return(tc.ret...)

			ctx := context.WithValue(context.Background(), core.LamassuContextKeyEventSubject, "dms/enclosing-operation")
			in := []reflect.Value{reflect.ValueOf(ctx)}
			for _, arg := range tc.args {
				in = append(in, reflect.ValueOf(arg))
			}
			reflect.ValueOf(svc).MethodByName(tc.method).Call(in)

			require.NotNil(t, c.ctx, "no audit record was published")
			subject, _ := c.ctx.Value(core.LamassuContextKeyEventSubject).(string)
			require.Equal(t, tc.want, subject)
		})
	}
}

var errFailed = errors.New("failed")

// withoutID turns a case into the same call failing with an empty input, so
// with no id known: its audit record names no resource rather than a bare
// prefix such as "certificate/".
func withoutID(tc subjectCase) subjectCase {
	args := make([]any, len(tc.args))
	for i, arg := range tc.args {
		args[i] = reflect.Zero(reflect.TypeOf(arg)).Interface()
	}
	ret := make([]any, len(tc.ret))
	for i, r := range tc.ret {
		if i == len(tc.ret)-1 {
			ret[i] = errFailed
		} else {
			ret[i] = reflect.Zero(reflect.TypeOf(r)).Interface()
		}
	}
	return subjectCase{name: tc.name + " without id", method: tc.method, args: args, ret: ret, want: ""}
}

func TestCAAuditRecordsNameTheirResource(t *testing.T) {
	build := func(c *captureAudit) (any, *mock.Mock) {
		next := new(svcmock.MockCAService)
		return NewCAAuditEventBusPublisher(*coreaudit.NewAuditPublisher(c))(next), &next.Mock
	}
	ca := &models.CACertificate{ID: "ca-1"}
	crt := &models.Certificate{SerialNumber: "0a0b"}
	profile := &models.IssuanceProfile{ID: "profile-1"}
	imported := &models.X509Certificate{SerialNumber: big.NewInt(0x0a0b)}
	assertAuditSubjects(t, build, []subjectCase{
		{"CreateCA", "CreateCA", []any{services.CreateCAInput{}}, []any{ca, nil}, "ca/ca-1"},
		{"CreateCA failed", "CreateCA", []any{services.CreateCAInput{}}, []any{(*models.CACertificate)(nil), errFailed}, ""},
		{"ImportCA", "ImportCA", []any{services.ImportCAInput{}}, []any{ca, nil}, "ca/ca-1"},
		{"UpdateCAStatus", "UpdateCAStatus", []any{services.UpdateCAStatusInput{CAID: "ca-1"}}, []any{ca, nil}, "ca/ca-1"},
		{"UpdateCAStatus failed", "UpdateCAStatus", []any{services.UpdateCAStatusInput{CAID: "ca-1"}}, []any{(*models.CACertificate)(nil), errFailed}, "ca/ca-1"},
		{"UpdateCAProfile", "UpdateCAProfile", []any{services.UpdateCAProfileInput{CAID: "ca-1"}}, []any{ca, nil}, "ca/ca-1"},
		{"UpdateCAMetadata", "UpdateCAMetadata", []any{services.UpdateCAMetadataInput{CAID: "ca-1"}}, []any{ca, nil}, "ca/ca-1"},
		{"ReissueCA", "ReissueCA", []any{services.ReissueCAInput{CAID: "ca-1"}}, []any{ca, nil}, "ca/ca-1"},
		{"DeleteCA", "DeleteCA", []any{services.DeleteCAInput{CAID: "ca-1"}}, []any{nil}, "ca/ca-1"},
		{"SignCertificate", "SignCertificate", []any{services.SignCertificateInput{CAID: "ca-1"}}, []any{crt, nil}, "certificate/0a0b"},
		{"SignCertificate failed", "SignCertificate", []any{services.SignCertificateInput{CAID: "ca-1"}}, []any{(*models.Certificate)(nil), errFailed}, ""},
		{"CreateCertificate", "CreateCertificate", []any{services.CreateCertificateInput{CAID: "ca-1"}}, []any{crt, nil}, "certificate/0a0b"},
		{"ImportCertificate", "ImportCertificate", []any{services.ImportCertificateInput{Certificate: imported}}, []any{crt, nil}, "certificate/0a0b"},
		{"ImportCertificate failed", "ImportCertificate", []any{services.ImportCertificateInput{Certificate: imported}}, []any{(*models.Certificate)(nil), errFailed}, "certificate/0a0b"},
		{"UpdateCertificateStatus", "UpdateCertificateStatus", []any{services.UpdateCertificateStatusInput{SerialNumber: "0a0b"}}, []any{crt, nil}, "certificate/0a0b"},
		{"UpdateCertificateMetadata", "UpdateCertificateMetadata", []any{services.UpdateCertificateMetadataInput{SerialNumber: "0a0b"}}, []any{crt, nil}, "certificate/0a0b"},
		{"DeleteCertificate", "DeleteCertificate", []any{services.DeleteCertificateInput{SerialNumber: "0a0b"}}, []any{nil}, "certificate/0a0b"},
		{"CreateIssuanceProfile", "CreateIssuanceProfile", []any{services.CreateIssuanceProfileInput{}}, []any{profile, nil}, "profile/profile-1"},
		{"UpdateIssuanceProfile", "UpdateIssuanceProfile", []any{services.UpdateIssuanceProfileInput{Profile: models.IssuanceProfile{ID: "profile-1"}}}, []any{profile, nil}, "profile/profile-1"},
		{"DeleteIssuanceProfile", "DeleteIssuanceProfile", []any{services.DeleteIssuanceProfileInput{ProfileID: "profile-1"}}, []any{nil}, "profile/profile-1"},
	})
}

func TestKMSAuditRecordsNameTheirResource(t *testing.T) {
	build := func(c *captureAudit) (any, *mock.Mock) {
		next := new(svcmock.MockKMSService)
		return NewKMSAuditEventBusPublisher(*coreaudit.NewAuditPublisher(c))(next), &next.Mock
	}
	// A key may be requested by alias or digest: the record names it by its id
	// once the service returns it.
	key := &models.Key{ID: "key-uuid", KeyID: "engine-name"}
	assertAuditSubjects(t, build, []subjectCase{
		{"CreateKey", "CreateKey", []any{services.CreateKeyInput{}}, []any{key, nil}, "kms/key-uuid"},
		{"CreateKey failed", "CreateKey", []any{services.CreateKeyInput{}}, []any{(*models.Key)(nil), errFailed}, ""},
		{"ImportKey", "ImportKey", []any{services.ImportKeyInput{}}, []any{key, nil}, "kms/key-uuid"},
		{"UpdateKeyMetadata", "UpdateKeyMetadata", []any{services.UpdateKeyMetadataInput{ID: "alias-1"}}, []any{key, nil}, "kms/key-uuid"},
		{"UpdateKeyMetadata failed", "UpdateKeyMetadata", []any{services.UpdateKeyMetadataInput{ID: "alias-1"}}, []any{(*models.Key)(nil), errFailed}, "kms/alias-1"},
		{"UpdateKeyAliases", "UpdateKeyAliases", []any{services.UpdateKeyAliasesInput{ID: "alias-1"}}, []any{key, nil}, "kms/key-uuid"},
		{"UpdateKeyName", "UpdateKeyName", []any{services.UpdateKeyNameInput{ID: "alias-1"}}, []any{key, nil}, "kms/key-uuid"},
		{"UpdateKeyTags", "UpdateKeyTags", []any{services.UpdateKeyTagsInput{ID: "alias-1"}}, []any{key, nil}, "kms/key-uuid"},
		{"DeleteKeyByID", "DeleteKeyByID", []any{services.GetKeyInput{Identifier: "alias-1"}}, []any{nil}, "kms/alias-1"},
		{"SignMessage", "SignMessage", []any{services.SignMessageInput{Identifier: "alias-1"}}, []any{&models.MessageSignature{}, nil}, "kms/alias-1"},
		{"VerifySignature", "VerifySignature", []any{services.VerifySignInput{Identifier: "alias-1"}}, []any{&models.MessageValidation{}, nil}, "kms/alias-1"},
	})
}

func TestDeviceManagerAuditRecordsNameTheirResource(t *testing.T) {
	build := func(c *captureAudit) (any, *mock.Mock) {
		next := new(svcmock.MockDeviceManagerService)
		return NewDeviceAuditEventPublisher(*coreaudit.NewAuditPublisher(c))(next), &next.Mock
	}
	device := &models.Device{ID: "device-1"}
	group := &models.DeviceGroup{ID: "group-1"}
	assertAuditSubjects(t, build, []subjectCase{
		{"CreateDevice", "CreateDevice", []any{services.CreateDeviceInput{ID: "device-1"}}, []any{device, nil}, "device/device-1"},
		{"CreateDeviceEvent", "CreateDeviceEvent", []any{services.CreateDeviceEventInput{DeviceID: "device-1"}}, []any{&models.DeviceEvent{}, nil}, "device/device-1/event"},
		{"UpdateDeviceStatus", "UpdateDeviceStatus", []any{services.UpdateDeviceStatusInput{ID: "device-1"}}, []any{device, nil}, "device/device-1"},
		{"UpdateDeviceIdentitySlot", "UpdateDeviceIdentitySlot", []any{services.UpdateDeviceIdentitySlotInput{ID: "device-1"}}, []any{device, nil}, "device/device-1"},
		{"UpdateDeviceMetadata", "UpdateDeviceMetadata", []any{services.UpdateDeviceMetadataInput{ID: "device-1"}}, []any{device, nil}, "device/device-1"},
		{"DeleteDevice", "DeleteDevice", []any{services.DeleteDeviceInput{ID: "device-1"}}, []any{nil}, "device/device-1"},
		{"CreateDeviceGroup", "CreateDeviceGroup", []any{services.CreateDeviceGroupInput{}}, []any{group, nil}, "device-group/group-1"},
		{"UpdateDeviceGroup", "UpdateDeviceGroup", []any{services.UpdateDeviceGroupInput{ID: "group-1"}}, []any{group, nil}, "device-group/group-1"},
		{"DeleteDeviceGroup", "DeleteDeviceGroup", []any{services.DeleteDeviceGroupInput{ID: "group-1"}}, []any{nil}, "device-group/group-1"},
	})
}

func TestDMSAuditRecordsNameTheirResource(t *testing.T) {
	build := func(c *captureAudit) (any, *mock.Mock) {
		next := new(svcmock.MockDMSManagerService)
		return NewDmsAuditEventPublisher(*coreaudit.NewAuditPublisher(c))(next), &next.Mock
	}
	dms := &models.DMS{ID: "dms-1"}
	crt := &x509.Certificate{SerialNumber: big.NewInt(1)}
	csr := &x509.CertificateRequest{}
	assertAuditSubjects(t, build, []subjectCase{
		{"CreateDMS", "CreateDMS", []any{services.CreateDMSInput{ID: "dms-1"}}, []any{dms, nil}, "dms/dms-1"},
		{"UpdateDMS", "UpdateDMS", []any{services.UpdateDMSInput{ID: "dms-1"}}, []any{dms, nil}, "dms/dms-1"},
		{"UpdateDMSMetadata", "UpdateDMSMetadata", []any{services.UpdateDMSMetadataInput{ID: "dms-1"}}, []any{dms, nil}, "dms/dms-1"},
		{"DeleteDMS", "DeleteDMS", []any{services.DeleteDMSInput{ID: "dms-1"}}, []any{nil}, "dms/dms-1"},
		{"Enroll", "Enroll", []any{csr, "dms-1"}, []any{crt, nil}, "dms/dms-1"},
		{"Reenroll", "Reenroll", []any{csr, "dms-1"}, []any{crt, nil}, "dms/dms-1"},
		{"ServerKeyGen", "ServerKeyGen", []any{csr, "dms-1"}, []any{crt, "key", nil}, "dms/dms-1"},
		// Inside an enrollment the binding is about the device, not the DMS.
		{"BindIdentityToDevice", "BindIdentityToDevice", []any{services.BindIdentityToDeviceInput{DeviceID: "device-1"}}, []any{&models.BindIdentityToDeviceOutput{}, nil}, "device/device-1"},
	})
}

func TestCRLAuditRecordsNameTheirResource(t *testing.T) {
	build := func(c *captureAudit) (any, *mock.Mock) {
		next := new(svcmock.MockVAService)
		return NewCRLAuditEventPublisher(*coreaudit.NewAuditPublisher(c))(next), &next.Mock
	}
	settings := &models.CRLSettings{}
	assertAuditSubjects(t, build, []subjectCase{
		{"UpdateCRLSettings", "UpdateCRLSettings", []any{services.UpdateCRLSettingsInput{CAID: "ca-1"}}, []any{settings, nil}, "crl/ca-1"},
		{"CalculateCRL", "CalculateCRL", []any{services.CalculateCRLInput{CAID: "ca-1"}}, []any{&x509.RevocationList{}, nil}, "crl/ca-1"},
		{"InitCRLSettings", "InitCRLSettings", []any{"ca-1"}, []any{settings, nil}, "crl/ca-1"},
		{"FinalizeCRLSettings", "FinalizeCRLSettings", []any{services.FinalizeCRLSettingsInput{CAID: "ca-1"}}, []any{settings, (*x509.RevocationList)(nil), nil}, "crl/ca-1"},
		{"ArchiveCRLSettings", "ArchiveCRLSettings", []any{services.ArchiveCRLSettingsInput{CAID: "ca-1"}}, []any{settings, nil}, "crl/ca-1"},
		{"DeleteCRLSettings", "DeleteCRLSettings", []any{services.DeleteCRLSettingsInput{CAID: "ca-1"}}, []any{nil}, "crl/ca-1"},
	})
}

// An enrollment binds the issued certificate through the audited service: the
// nested binding record is about the device, while the enrollment record keeps
// being about the DMS.
func TestNestedBindingAuditNamesTheDeviceAndEnrollNamesTheDMS(t *testing.T) {
	subjects := map[string]string{}
	pub := subjectsByType(subjects)
	next := &svcmock.MockDMSManagerService{}
	svc := NewDmsAuditEventPublisher(*coreaudit.NewAuditPublisher(pub))(next)
	next.On("BindIdentityToDevice", mock.Anything, mock.Anything).Return(&models.BindIdentityToDeviceOutput{}, nil)
	next.On("Enroll", mock.Anything, mock.Anything, "dms-1").Run(func(args mock.Arguments) {
		_, err := svc.BindIdentityToDevice(args.Get(0).(context.Context), services.BindIdentityToDeviceInput{DeviceID: "device-1"})
		require.NoError(t, err)
	}).Return(&x509.Certificate{SerialNumber: big.NewInt(1)}, nil)

	_, err := svc.Enroll(context.Background(), &x509.CertificateRequest{}, "dms-1")

	require.NoError(t, err)
	require.Equal(t, "device/device-1", subjects["audit.dms.bind-device-id"])
	require.Equal(t, "dms/dms-1", subjects["audit.dms.enroll"])
}

type subjectsByType map[string]string

func (s subjectsByType) PublishCloudEvent(ctx context.Context, _ any) {
	subject, _ := ctx.Value(core.LamassuContextKeyEventSubject).(string)
	s[ctx.Value(core.LamassuContextKeyEventType).(string)] = subject
}
