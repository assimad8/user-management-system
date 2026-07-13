package http

import (
	"embed"
	"net/http"
)

//go:embed docs/openapi.json
var openAPISpec embed.FS

// swaggerUIPage is a minimal HTML shell that loads Swagger UI from a
// CDN (no npm install, no build step) and points it at our own spec
// file. This is the entire "docs page" — Swagger UI does all the
// actual rendering and request-building in the browser.
const swaggerUIPage1 = `<!DOCTYPE html>
<html>
<head>
  <title>User Management API — Docs</title>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/swagger-ui/5.11.0/swagger-ui.min.css">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/swagger-ui/5.11.0/swagger-ui-bundle.min.js"></script>
  <script>
    window.onload = () => {
      window.ui = SwaggerUIBundle({
        url: "/docs/openapi.json",
        dom_id: "#swagger-ui",
        presets: [SwaggerUIBundle.presets.apis],
        layout: "BaseLayout"
      });
    };
  </script>
</body>
</html>`

const swaggerUIPage = `<!DOCTYPE html>
<html>
<head>
  <title>User Management API — Docs</title>
</head>
<body>
  <script id="api-reference" data-url="/docs/openapi.json"></script>
  <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
</body>
</html>`

type DocsHandler struct{}

func NewDocsHandler() *DocsHandler {
	return &DocsHandler{}
}

// ServeUI serves the Swagger UI HTML shell.
func (h *DocsHandler) ServeUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(swaggerUIPage))
}

// ServeSpec serves the raw OpenAPI JSON, embedded into the binary at
// compile time via go:embed — no risk of the file being missing at
// runtime because it ships inside the executable itself.
func (h *DocsHandler) ServeSpec(w http.ResponseWriter, r *http.Request) {
	data, err := openAPISpec.ReadFile("docs/openapi.json")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "spec not found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}
