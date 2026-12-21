package httpserver

import (
	"embed"
	"net/http"
)

//go:embed serial_assets/xterm.css serial_assets/xterm.js serial_assets/addon-fit.js
var consoleAssets embed.FS

func (s *Server) serveConsoleAsset(w http.ResponseWriter, r *http.Request) bool {
	if !s.serialEnabled() || r.Method != "GET" {
		return false
	}
	var name, contentType string
	switch r.URL.Path {
	case "/ui/project/xterm.js":
		name, contentType = "xterm.js", "text/javascript; charset=utf-8"
	case "/ui/project/addon-fit.js":
		name, contentType = "addon-fit.js", "text/javascript; charset=utf-8"
	case "/ui/project/xterm.css":
		name, contentType = "xterm.css", "text/css; charset=utf-8"
	default:
		return false
	}
	data, err := consoleAssets.ReadFile("serial_assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return true
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(data)
	return true
}
