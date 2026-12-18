package subsystems

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type MockPostgresSubsystem struct{}

func (m *MockPostgresSubsystem) Run(bool) (*SubsystemBackend, error) {
	return &SubsystemBackend{}, nil
}

func TestRegisterAndRetrievePostgresSubsystem(t *testing.T) {
	// Create a mock Postgres subsystem
	mockPostgres := &MockPostgresSubsystem{}

	// Register the mock Postgres subsystem
	RegisterSubsystemBuilder(Postgres, mockPostgres)

	// Retrieve the registered Postgres subsystem
	retrievedSubsystem := GetSubsystemBuilder[Subsystem](Postgres)

	// Verify that the retrieved subsystem is the same as the registered one
	require.NotNil(t, retrievedSubsystem)
	assert.Equal(t, mockPostgres, retrievedSubsystem)
}

func TestPostgresSubsystemRun(t *testing.T) {
	// Create a mock Postgres subsystem
	mockPostgres := &MockPostgresSubsystem{}

	// Register the mock Postgres subsystem
	RegisterSubsystemBuilder(Postgres, mockPostgres)

	// Retrieve the registered Postgres subsystem
	retrievedSubsystem := GetSubsystemBuilder[Subsystem](Postgres)

	// Run the retrieved subsystem
	backend, err := retrievedSubsystem.Run(true)

	// Verify the result
	require.NoError(t, err)
	require.NotNil(t, backend)
}

func TestLookupSubsystemBuilderFindsRegisteredSubsystem(t *testing.T) {
	mock := &MockPostgresSubsystem{}
	RegisterSubsystemBuilder("lookup-test", mock)

	got, ok := LookupSubsystemBuilder[Subsystem]("lookup-test")

	require.True(t, ok)
	assert.Equal(t, mock, got)
}

func TestLookupSubsystemBuilderReportsMissingSubsystem(t *testing.T) {
	_, ok := LookupSubsystemBuilder[Subsystem]("never-registered")

	assert.False(t, ok)
}

func TestLookupSubsystemBuilderReportsSubsystemOfAnotherKind(t *testing.T) {
	RegisterSubsystemBuilder("not-storage", &MockPostgresSubsystem{})

	_, ok := LookupSubsystemBuilder[StorageSubsystem]("not-storage")

	assert.False(t, ok)
}
