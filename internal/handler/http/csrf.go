package http

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

const csrfCookieName = "csrf_token"
const csrfHeaderName = "X-CSRF-Token"

// CSRF implements the double-submit cookie pattern. It only provides
// real protection once authentication itself travels via cookies —
// with bearer-token auth (Authorization header, managed by frontend
// JS rather than automatically attached by the browser), classic CSRF
// isn't possible in the first place, so this middleware is a no-op
// safety net until/unless that changes.
//
// GET/HEAD/OPTIONS are exempt — CSRF only matters for state-changing
// requests (POST/PUT/DELETE); safe methods shouldn't mutate anything
// and don't need this check.
func CSRF() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Issue a token cookie if the caller doesn't have one yet —
			// this needs to happen on safe requests too (e.g. the initial
			// page load), so the frontend has something to read before
			// it ever needs to submit a POST.
			if _, err := r.Cookie(csrfCookieName); err != nil {
				token, genErr := generateCSRFToken()
				if genErr == nil {
					http.SetCookie(w, &http.Cookie{
						Name:     csrfCookieName,
						Value:    token,
						Path:     "/",
						HttpOnly: false, // deliberately readable by JS — that's the whole mechanism
						SameSite: http.SameSiteStrictMode,
						Secure:   true, // requires HTTPS in production; see note below for local dev
					})
				}
			}

			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}

			cookie, err := r.Cookie(csrfCookieName)
			if err != nil {
				writeError(w, http.StatusForbidden, "missing CSRF token")
				return
			}

			headerToken := r.Header.Get(csrfHeaderName)
			if headerToken == "" || headerToken != cookie.Value {
				writeError(w, http.StatusForbidden, "invalid CSRF token")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func generateCSRFToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
