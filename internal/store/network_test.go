package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// NET-04, NET-05: edits and history survive restart and reject lost updates.
func TestNetworkAtomicHistoryAndMigration(t *testing.T) {
	if err := os.MkdirAll("../../tmp", 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("../../tmp", "network-store-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	state, err := s.NetworkState()
	if err != nil || state.Onboarding != "pending" {
		t.Fatalf("fresh state=%+v err=%v", state, err)
	}
	state.Rules = append(state.Rules, NetworkRule{ID: "one", Rule: "||ads.example^", Enabled: true})
	state.Exclusions = []NetworkExclusion{{Source: "https://example.com/list", Rule: "0.0.0.0 ads.example # original"}}
	if err := s.SaveNetworkState("actor", 0, state, "rule.create"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveNetworkState("other", 0, state, "rule.create"); !errors.Is(err, ErrNetworkConflict) {
		t.Fatalf("stale edit=%v", err)
	}
	history, err := s.NetworkHistory(0, 100)
	if err != nil || len(history) != 1 || history[0].Actor != "actor" || history[0].Before == history[0].After {
		t.Fatalf("history=%+v err=%v", history, err)
	}
	if _, err := s.db.Exec("UPDATE network_history SET actor = 'tampered'"); err == nil {
		t.Fatal("history is mutable")
	}
	if _, err := s.db.Exec("DELETE FROM network_history"); err == nil {
		t.Fatal("history is deletable")
	}
	// An audit write failure must roll back the settings mutation.
	if _, err := s.db.Exec("CREATE TRIGGER reject_audit BEFORE INSERT ON network_history BEGIN SELECT RAISE(ABORT, 'disk failure'); END"); err != nil {
		t.Fatal(err)
	}
	state.Onboarding = "skipped"
	if err := s.SaveNetworkState("actor", 1, state, "onboarding.skip"); err == nil {
		t.Fatal("missing audit accepted")
	}
	if _, err := s.db.Exec("DROP TRIGGER reject_audit"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	state, err = s.NetworkState()
	if err != nil || state.Revision != 1 || len(state.Rules) != 1 || len(state.Exclusions) != 1 || state.Exclusions[0].Rule != "0.0.0.0 ads.example # original" || state.Onboarding != "pending" {
		t.Fatalf("reopened=%+v err=%v", state, err)
	}
	// Any pre-existing installation, even one without accounts, gets no offer.
	oldPath := filepath.Join(dir, "old.db")
	old, err := sql.Open("sqlite", oldPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(schema); err != nil {
		t.Fatal(err)
	}
	old.Close()
	legacy, err := Open(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	state, err = legacy.NetworkState()
	if err != nil || state.Onboarding != "unavailable" {
		t.Fatalf("legacy=%+v err=%v", state, err)
	}
}

// NET-04, REL-02: refreshing cached content without its audit record would
// create an unrecorded shared change. Both writes must roll back together.
func TestNetworkRefreshAtomicAudit(t *testing.T) {
	if err := os.MkdirAll("../../tmp", 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("../../tmp", "network-refresh-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s, err := Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key := "network-public:https://example.com/list"
	if err := s.SetCachedBlocklist(key, []byte("old")); err != nil {
		t.Fatal(err)
	}
	generation := s.BeginBlocklistRefresh(key)
	defer s.EndBlocklistRefresh(key, generation)
	attempts := []NetworkRefreshAttempt{{URL: "https://example.com/list", Key: key, Generation: generation, Content: []byte("new")}}
	if _, err := s.db.Exec("CREATE TRIGGER reject_refresh_audit BEFORE INSERT ON network_history BEGIN SELECT RAISE(ABORT, 'disk failure'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PublishNetworkRefresh("actor", attempts); err == nil {
		t.Fatal("unaudited refresh accepted")
	}
	cached, _ := s.GetCachedBlocklist(key)
	if string(cached.Content) != "old" {
		t.Fatal("audit failure changed cache")
	}
	if _, err := s.db.Exec("DROP TRIGGER reject_refresh_audit"); err != nil {
		t.Fatal(err)
	}
	results, err := s.PublishNetworkRefresh("actor", attempts)
	if err != nil || len(results) != 1 || results[0].Status != "refreshed" {
		t.Fatalf("results=%+v err=%v", results, err)
	}
	cached, _ = s.GetCachedBlocklist(key)
	if string(cached.Content) != "new" {
		t.Fatal("refresh not published")
	}
	statuses, err := s.NetworkRefreshStatuses()
	if err != nil || statuses["https://example.com/list"].Status != "refreshed" {
		t.Fatalf("statuses=%+v err=%v", statuses, err)
	}
	history, _ := s.NetworkHistory(0, 100)
	if len(history) != 1 {
		t.Fatalf("history=%+v", history)
	}
	if history[0].Before == "null" {
		t.Fatal("refresh history omitted previous cache metadata")
	}
	newer := s.BeginBlocklistRefresh(key)
	defer s.EndBlocklistRefresh(key, newer)
	results, err = s.PublishNetworkRefresh("actor", attempts)
	if err != nil || results[0].Status != "superseded" {
		t.Fatalf("older refresh=%+v err=%v", results, err)
	}
}
