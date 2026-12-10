package errs

import "errors"

var (
	ErrSubscriptionNotFound error = errors.New("subscription not found")
)
