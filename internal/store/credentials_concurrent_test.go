package store

import (
	"fmt"
	"path/filepath"
	"testing"
)

// ADM-06, ONB-03: concurrent registrations must all succeed, with only the
// first stored account receiving admin rights.
func TestConcurrentCredentialRegistration(t *testing.T) {
	for _, separateStores := range []bool{false, true} {
		for _, existing := range []string{"none", "admin", "ordinary"} {
			t.Run(fmt.Sprintf("separate_stores=%t/existing=%s", separateStores, existing), func(t *testing.T) {
				// Repeat the empty-database race without sleeps or production hooks.
				for round := range 20 {
					path := filepath.Join(t.TempDir(), "registration.db")
					s, err := Open(path)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { s.Close() })
					other := s
					if separateStores {
						other, err = Open(path)
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { other.Close() })
					}
					if existing != "none" {
						if err := s.SaveCredential("existing", []byte("existing-key")); err != nil {
							t.Fatal(err)
						}
						if err := s.SetAdmin("existing", existing == "admin"); err != nil {
							t.Fatal(err)
						}
					}

					const registrations = 8
					start := make(chan struct{})
					results := make(chan error, registrations)
					for i := range registrations {
						writer := s
						if i%2 == 1 {
							writer = other
						}
						go func() {
							<-start
							results <- writer.SaveCredential(fmt.Sprintf("new-%d", i), []byte("new-key"))
						}()
					}
					close(start)
					for range registrations {
						if err := <-results; err != nil {
							t.Errorf("round %d: registration failed: %v", round, err)
						}
					}
					creds, err := s.ListCredentials()
					if err != nil {
						t.Fatal(err)
					}
					wantAccounts, wantAdmins := registrations, 1
					if existing != "none" {
						wantAccounts++
					}
					if existing == "ordinary" {
						wantAdmins = 0
					}
					admins := 0
					for _, cred := range creds {
						if cred.IsAdmin {
							admins++
							if existing != "none" && cred.ID != "existing" {
								t.Errorf("round %d: subsequent account %s became admin", round, cred.ID)
							}
						}
					}
					if len(creds) != wantAccounts || admins != wantAdmins {
						t.Fatalf("round %d: got %d accounts, %d admins; want %d accounts, %d admins", round, len(creds), admins, wantAccounts, wantAdmins)
					}
				}
			})
		}
	}
}
