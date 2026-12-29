package main

import (
	"net/http"
	"strings"
)

// Browser-origin barrier, not authentication against other local processes.
func protectUI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		if r.Host != "127.0.0.1:8081" {
			http.Error(w, "Host no permitido", 403)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "http://127.0.0.1:8081" {
			http.Error(w, "Origen no permitido", 403)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Header.Get("X-MiProxy-UI") != "1" {
				http.Error(w, "Solicitud no permitida", 403)
				return
			}
			if r.Method != "GET" && r.Method != "POST" {
				http.Error(w, "Método no permitido", 405)
				return
			}
			switch r.URL.Path {
			case "/api/intercept/toggle", "/api/intercept/resolve", "/api/intercept/drop-all", "/api/history/clear", "/api/resend", "/api/har/import", "/api/intruder", "/api/autorize", "/api/param-miner", "/api/jwt/sign":
				if r.Method != "POST" {
					http.Error(w, "Método no permitido", 405)
					return
				}
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
		} else if r.URL.Path != "/" || r.Method != "GET" {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
