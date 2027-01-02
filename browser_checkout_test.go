package main

import (
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
)

// INT-04: a payment return must survive query cleanup, and a receipt
// reload must not submit another payment.
func TestBrowserCheckout(t *testing.T) {
	browserModes(t, func(t *testing.T, mode string) {
		var counts checkoutCounts
		runBrowserJourney(t, "checkout", mode, checkoutSites(&counts), []string{"shop.test", "payments.test"}, "||shop.test^$removeparam=utm_source")
		if n := counts.payments.Load(); n != 1 {
			t.Errorf("payment submissions = %d, want 1", n)
		}
		if n := counts.callbacks.Load(); n != 1 {
			t.Errorf("payment returns = %d, want 1", n)
		}
		if n := counts.receipts.Load(); n != 2 {
			t.Errorf("receipt requests = %d, want 2", n)
		}
		want := int32(1)
		if mode == "filtered" {
			want = 0
		}
		if n := counts.campaigns.Load(); n != want {
			t.Errorf("returns with utm_source = %d, want %d", n, want)
		}
	})
}

type checkoutCounts struct {
	payments, callbacks, campaigns, receipts atomic.Int32
}

func checkoutSites(counts *checkoutCounts) http.Handler {
	const order = "basket+42/blue="
	mux := http.NewServeMux()
	mux.HandleFunc("GET shop.test/checkout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "cart", Value: order, Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteLaxMode})
		fmt.Fprint(w, `<!doctype html><form method="post" action="https://payments.test/pay">
    <input type="hidden" name="order" value="basket+42/blue=">
    <input type="hidden" name="amount" value="1250">
    <button>Check out</button></form>`)
	})
	mux.HandleFunc("POST payments.test/pay", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "https://shop.test" || r.PostFormValue("order") != order || r.PostFormValue("amount") != "1250" {
			http.Error(w, "invalid checkout", 400)
			return
		}
		fmt.Fprint(w, `<!doctype html><form method="post" action="/confirm">
    <button name="confirm" value="yes">Pay $12.50</button></form>`)
	})
	mux.HandleFunc("POST payments.test/confirm", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("confirm") != "yes" {
			http.Error(w, "confirmation required", 400)
			return
		}
		counts.payments.Add(1)
		http.Redirect(w, r, "https://shop.test/paid?order="+url.QueryEscape(order)+"&utm_source=payments&result=approved", http.StatusSeeOther)
	})
	mux.HandleFunc("GET shop.test/paid", func(w http.ResponseWriter, r *http.Request) {
		counts.callbacks.Add(1)
		q := r.URL.Query()
		if q.Has("utm_source") {
			if q.Get("utm_source") != "payments" {
				http.Error(w, "invalid campaign", 400)
				return
			}
			counts.campaigns.Add(1)
		}
		cart, err := r.Cookie("cart")
		if err != nil || cart.Value != order || q.Get("order") != order || q.Get("result") != "approved" {
			http.Error(w, "invalid payment return", 400)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "receipt", Value: order, Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, "/receipt", http.StatusSeeOther)
	})
	mux.HandleFunc("GET shop.test/receipt", func(w http.ResponseWriter, r *http.Request) {
		receipt, err := r.Cookie("receipt")
		if err != nil || receipt.Value != order {
			http.Error(w, "receipt missing", 403)
			return
		}
		counts.receipts.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, `<!doctype html><h1>Paid $12.50</h1>`)
	})
	return mux
}
