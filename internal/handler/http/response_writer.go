package http

import "net/http"

// statusRecorder wraps http.ResponseWriter to capture the status code,
// since the standard interface doesn't expose it after the fact.
// WriteHeader is only called explicitly by handlers that set a non-200
// status — if a handler never calls it, statusCode stays at the
// zero-value 0, so we default it to 200 when logging (net/http itself
// defaults to 200 if WriteHeader is never called).
type statusRecorder struct {
	http.ResponseWriter
	statusCode int
}

func newStatusRecorder(w http.ResponseWriter) *statusRecorder {
	return &statusRecorder{ResponseWriter: w, statusCode: http.StatusOK}
}

func (r *statusRecorder) WriteHeader(code int) {
	r.statusCode = code
	r.ResponseWriter.WriteHeader(code)
}
