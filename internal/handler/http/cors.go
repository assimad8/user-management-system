package http

import (
	"net/http"
	"slices"
)

func CORS(allowedOrigins []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")

			// Only echo back the Origin header if it's actually on the
			// allow-list — this is deliberately NOT a wildcard "*",
			// since "*" combined with credentials (cookies/auth headers)
			// is explicitly disallowed by browsers anyway, and even
			// where it's technically allowed, a wildcard defeats the
			// entire purpose of an origin allow-list.
			if origin != "" && slices.Contains(allowedOrigins, origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Vary", "Origin") // tells caches the response varies by Origin
			}

			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token")

			// Browsers send an OPTIONS "preflight" request before the
			// real one for most non-trivial cross-origin requests (e.g.
			// anything with a JSON body or Authorization header). The
			// preflight just wants the headers above — it should get a
			// quick 204 with no body, not be forwarded to your actual
			// handler logic.
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
