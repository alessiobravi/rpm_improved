package store

import "context"

// AnyPasskeys reports whether a single passkey is registered anywhere.
//
// The sign-in screen uses it to decide whether to offer passkey sign-in
// at all. Offering it when nobody has one produces a browser prompt
// that can only fail, which reads as the product being broken rather
// than as the feature being unused.
func (s *Store) AnyPasskeys(ctx context.Context) (bool, error) {
	var n int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM webauthn_credential`).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}
