package http

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"manage/internal/domain"
	"manage/internal/handler/http/dto"
	"manage/internal/usecase"
	"manage/pkg/logger"
	"manage/pkg/ratelimit"
)

// contextKey is an unexported type to avoid colissions with context
// keys set by other packages
type contextKey string

const userIDContextKey contextKey = "userID"

func AuthMiddleware(tokenGen usecase.TokenGenerator, revocationChecker usecase.RevocationChecker) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				writeError(w, http.StatusUnauthorized, "missing authorization header")
				return
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || parts[0] != "Bearer" {
				writeError(w, http.StatusUnauthorized, "invalid authorization header format")
				return
			}

			userID, err := tokenGen.Validate(parts[1])
			if err != nil {
				writeError(w, http.StatusUnauthorized, "invalid or expired token")
				return
			}

			revoked, err := revocationChecker.IsRevoked(r.Context(), userID)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "unable to verify session status")
				return
			}
			if revoked {
				writeError(w, http.StatusUnauthorized, "account is no longer active")
				return
			}

			ctx := context.WithValue(r.Context(), userIDContextKey, userID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func RateLimitByField(limiter *ratelimit.Limiter, fieldName string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid request body")
				return
			}
			// restor the body for the real handler
			r.Body = io.NopCloser(bytes.NewReader(body))

			var peek map[string]any
			if err := json.Unmarshal(body, &peek); err != nil {
				writeError(w, http.StatusBadRequest, "invalid request body")
				return
			}

			key, ok := peek[fieldName].(string)
			if !ok || "" == key {
				// Missing the field entirely - let the real
				// handler's won validation reject it with a
				// clearer error ,rather than this midleware tring
				// to explain a missing field itself
				next.ServeHTTP(w, r)
				return
			}

			if !limiter.Allow(key) {
				writeError(w, http.StatusTooManyRequests, "too many attemps for this login, please request a new one")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func UserIDFromContext(ctx context.Context) (string, bool) {
	userID, ok := ctx.Value(userIDContextKey).(string)
	return userID, ok
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, dto.ErrorResponse{
		Error: message,
	})
}

type PermissionChecker interface {
	HasPermission(ctx context.Context, userID string, permission domain.Permission) (bool, error)
}

func RequirePermission(checker PermissionChecker, permission domain.Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID, ok := UserIDFromContext(r.Context())
			if !ok {
				writeError(w, http.StatusUnauthorized, "missing authentication")
				return
			}

			allowed, err := checker.HasPermission(r.Context(), userID, permission)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal server error")
				return
			}

			if !allowed {
				writeError(w, http.StatusUnauthorized, "insufficient permissions")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequestLogger logs one line per request: method, path, status, and
// latency. It wraps EVERY route (unlike AuthMiddleware/RequirePermission,
// which only apply to protected routes), so it should be the outermost
// middleware in the chain — see main.go wiring below.
func RequestLogger(log *logger.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			recorder := newStatusRecorder(w)

			next.ServeHTTP(recorder, r)

			log.Info("http request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", recorder.statusCode,
				"duration_ms", time.Since(start).Milliseconds(),
				"remote_addr", r.RemoteAddr,
			)
		})
	}
}

// RateLimitByIP applies a rate limiter keyed by the client's IP address.
// It depends on *ratelimit.Limiter directly (a concrete type, not an
// interface) — rate limiting is infrastructure plumbing here, not a
// business rule the usecase layer needs to know about or swap out.
func RateLimitByIP(limiter *ratelimit.Limiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r)

			if !limiter.Allow(ip) {
				writeError(w, http.StatusTooManyRequests, "too many login attempts, please try again later")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// clientIP extracts just the IP, stripping the port that r.RemoteAddr
// includes by default (e.g. "127.0.0.1:54321" -> "127.0.0.1"). It also
// prefers X-Forwarded-For when present, since RemoteAddr alone will
// only ever show a reverse proxy's IP once this sits behind one — see
// the note about this from when we added request logging.
func ClientIP(r *http.Request) string {
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		// X-Forwarded-For can be a comma-separated list if the request
		// passed through multiple proxies; the first entry is the
		// original client.
		if before, _, ok := strings.Cut(forwarded, ","); ok {
			return strings.TrimSpace(before)
		}
		return strings.TrimSpace(forwarded)
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr // fallback if it wasn't in host:port form
	}
	return host
}
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr // fallback if it wasn't in host:port form
	}
	return host
}
