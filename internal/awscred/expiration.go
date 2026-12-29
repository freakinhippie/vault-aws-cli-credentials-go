package awscred

import "time"

// SkewedExpiration leaves a margin for clock skew while preserving most of a
// short session's remaining lifetime.
func SkewedExpiration(expiration time.Time, lifetime time.Duration) time.Time {
	return expiration.Add(-min(30*time.Second, lifetime/10))
}
