package subsystems

import (
	"context"
	"sync"

	"gorm.io/gorm"
)

type SubsystemBackend struct {
	Config     any
	Extra      *map[string]any
	BeforeEach func() error
	AfterSuite func()
	// OpenGORM, when set by a storage subsystem, opens a connection to the
	// test database so tests can prepare states the services never reach.
	OpenGORM func(ctx context.Context) (*gorm.DB, error)
}

type Subsystem interface {
	Run(exposeAsStandardPort bool) (*SubsystemBackend, error)
}

type StorageSubsystem interface {
	Subsystem
	Prepare(dbs []string) error
}

type ParametrizedSubsystem interface {
	Subsystem
	Prepare(config map[string]any) error
}

type SubsystemProvider string

const (
	Postgres SubsystemProvider = "postgres"
	Oracle   SubsystemProvider = "oracle"
	CouchDB  SubsystemProvider = "couchdb"
	RabbitMQ SubsystemProvider = "rabbitmq"
	Vault    SubsystemProvider = "vault"
	Pkcs11   SubsystemProvider = "pkcs11"
	Aws      SubsystemProvider = "aws"
	Azure    SubsystemProvider = "azure"
)

var (
	subsystemsMapMu sync.RWMutex
	subsystemsMap   = make(map[SubsystemProvider]Subsystem)
)

func RegisterSubsystemBuilder(name SubsystemProvider, subsystem Subsystem) {
	subsystemsMapMu.Lock()
	defer subsystemsMapMu.Unlock()

	subsystemsMap[name] = subsystem
}

func GetSubsystemBuilder[E Subsystem](name SubsystemProvider) E {
	subsystemsMapMu.RLock()
	subsystem := subsystemsMap[name]
	subsystemsMapMu.RUnlock()

	return subsystem.(E)
}

// LookupSubsystemBuilder returns the subsystem registered under name, and
// false when none is registered or it is not of kind E.
func LookupSubsystemBuilder[E Subsystem](name SubsystemProvider) (E, bool) {
	subsystemsMapMu.RLock()
	subsystem, ok := subsystemsMap[name]
	subsystemsMapMu.RUnlock()
	if !ok {
		var zero E
		return zero, false
	}
	e, ok := subsystem.(E)
	return e, ok
}
