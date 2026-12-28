package assemblers

// Register the AMQP and AWS event bus providers for every backend service.
// The core event bus looks providers up in a registry filled by these init
// functions, so the import must not depend on another file in this package.
import _ "github.com/lamassuiot/lamassuiot/v4/backend/pkg/eventbus/builder"
