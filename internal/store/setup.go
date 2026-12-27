package store

import "time"

// Setup successes are hints for captive setup prompts only. They are kept
// separate from sessions, credentials, rules and certificate rejection state.
func (s *Store) LoadSetupSuccesses(now time.Time) (map[string]time.Time, error) {
	if err := s.ExpireSetupSuccesses(now); err != nil {
		return nil, err
	}
	rows, err := s.db.Query("SELECT ip, expires_at FROM setup_successes")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make(map[string]time.Time)
	for rows.Next() {
		var ip string
		var expiry int64
		if err := rows.Scan(&ip, &expiry); err != nil {
			return nil, err
		}
		records[ip] = time.Unix(0, expiry)
	}
	return records, rows.Err()
}

func (s *Store) ExpireSetupSuccesses(now time.Time) error {
	_, err := s.db.Exec("DELETE FROM setup_successes WHERE expires_at <= ?", now.UnixNano())
	return err
}

func (s *Store) SaveSetupSuccess(ip string, expires time.Time) error {
	_, err := s.db.Exec(`INSERT INTO setup_successes (ip, expires_at) VALUES (?, ?)
 ON CONFLICT(ip) DO UPDATE SET expires_at = excluded.expires_at`, ip, expires.UnixNano())
	return err
}
