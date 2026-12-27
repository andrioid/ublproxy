package main

import (
	"encoding/base64"
	"fmt"
	"testing"
)

// ADM-06, ONB-03: losing the race for first admin must still produce a usable
// account and session, including when an account already exists.
func TestConcurrentPasskeyRegistration(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing=%t", existing), func(t *testing.T) {
			for round := range 20 {
				api := testAPI(t)
				if existing {
					token := registerWithCredIDAndGetToken(t, api, []byte("existing"))
					if _, err := api.store.ValidateSession(token); err != nil {
						t.Fatal(err)
					}
				}
				const registrations = 8
				// Run each registration as a subtest so a helper's Fatal cannot
				// strand a collector. Parallel subtests start together when their
				// parent returns and finish before the account assertions below.
				t.Run("registrations", func(t *testing.T) {
					for i := range registrations {
						t.Run(fmt.Sprint(i), func(t *testing.T) {
							t.Parallel()
							id := []byte(fmt.Sprintf("new-%d", i))
							token := registerWithCredIDAndGetToken(t, api, id)
							session, err := api.store.ValidateSession(token)
							if err != nil {
								t.Fatalf("registration returned an unusable session: %v", err)
							}
							if session.CredentialID != base64.RawURLEncoding.EncodeToString(id) {
								t.Errorf("session belongs to %s, want credential %s", session.CredentialID, id)
							}
						})
					}
				})
				creds, err := api.store.ListCredentials()
				if err != nil {
					t.Fatal(err)
				}
				wantAccounts := registrations
				if existing {
					wantAccounts++
				}
				admins := 0
				for _, cred := range creds {
					if cred.IsAdmin {
						admins++
						if existing && cred.ID != base64.RawURLEncoding.EncodeToString([]byte("existing")) {
							t.Errorf("subsequent account %s became admin", cred.ID)
						}
					}
				}
				if len(creds) != wantAccounts || admins != 1 {
					t.Fatalf("round %d: got %d accounts, %d admins; want %d accounts, 1 admin", round, len(creds), admins, wantAccounts)
				}
			}
		})
	}
}
