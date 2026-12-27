package store

import "testing"

// REL-02, RULE-05: completing a refresh with unchanged content must still
// supersede older downloads, even with identical fetch timestamps.
func TestCacheBlocklistDownloadPreservesCompletedRefresh(t *testing.T) {
	s := testStore(t)
	const url = "https://example.test/list"
	for _, populated := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing", true: "existing"}[populated], func(t *testing.T) {
			if populated {
				if err := s.SetCachedBlocklist(url, []byte("current")); err != nil {
					t.Fatal(err)
				}
			}
			previous, err := s.GetCachedBlocklist(url)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.SetCachedBlocklist(url, []byte("current")); err != nil {
				t.Fatal(err)
			}
			if previous != nil {
				// Force the timestamp collision rather than depending on clock speed.
				if _, err := s.db.Exec("UPDATE blocklist_cache SET fetched_at = ? WHERE url = ?", previous.FetchedAt.Format("2006-01-02 15:04:05"), url); err != nil {
					t.Fatal(err)
				}
			}
			saved, err := s.CacheBlocklistDownload(url, []byte("older download"), previous)
			if err != nil {
				t.Fatal(err)
			}
			if saved {
				t.Fatal("older download overwrote completed refresh")
			}
			current, err := s.GetCachedBlocklist(url)
			if err != nil || current == nil {
				t.Fatalf("cache missing: %v", err)
			}
			if string(current.Content) != "current" {
				t.Fatalf("cache = %q", current.Content)
			}
			saved, err = s.CacheBlocklistDownload(url, []byte("next download"), current)
			if err != nil || !saved {
				t.Fatalf("unchanged snapshot should be writable: saved=%v, err=%v", saved, err)
			}
		})
	}
}

// REL-02: upgrading the cache format preserves last good copies, and the
// migration can run again on every startup.
func TestCacheRevisionMigrationPreservesLastGoodCopy(t *testing.T) {
	s := testStore(t)
	const url = "https://example.test/legacy"
	if err := s.SetCachedBlocklist(url, []byte("last good copy")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("ALTER TABLE blocklist_cache DROP COLUMN revision"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.migrate(); err != nil {
			t.Fatal(err)
		}
	}
	previous, err := s.GetCachedBlocklist(url)
	if err != nil || previous == nil {
		t.Fatalf("legacy cache missing: %v", err)
	}
	if string(previous.Content) != "last good copy" {
		t.Fatalf("legacy content = %q", previous.Content)
	}
	if err := s.SetCachedBlocklist(url, []byte("refreshed")); err != nil {
		t.Fatal(err)
	}
	saved, err := s.CacheBlocklistDownload(url, []byte("older download"), previous)
	if err != nil || saved {
		t.Fatalf("migration did not enable revision guard: saved=%v, err=%v", saved, err)
	}
}
