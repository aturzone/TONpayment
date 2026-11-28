package webhook

import "fmt"

// statusError carries the HTTP status of a rejected delivery so the retry loop can
// tell a transient failure (5xx, 429, network) from a permanent one (4xx).
type statusError struct{ code int }

func (e *statusError) Error() string { return fmt.Sprintf("status %d", e.code) }
