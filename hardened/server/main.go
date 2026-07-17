// Command server is the hardened token service for the demo.
//
// It is the same service as vulnerable/server, with each auth mistake fixed. The
// diff between the two token.go / webhook.go files is the teaching artifact.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
)

type config struct {
	livekitURL     string
	apiKey         string
	apiSecret      string
	port           string
	frontendOrigin string
}

func loadConfig() config {
	c := config{
		livekitURL:     os.Getenv("LIVEKIT_URL"),
		apiKey:         os.Getenv("LIVEKIT_API_KEY"),
		apiSecret:      os.Getenv("LIVEKIT_API_SECRET"),
		port:           os.Getenv("TOKEN_SERVER_PORT"),
		frontendOrigin: os.Getenv("FRONTEND_ORIGIN"),
	}
	if c.port == "" {
		c.port = "8080"
	}
	if c.frontendOrigin == "" {
		c.frontendOrigin = "http://localhost:5173"
	}
	return c
}

func main() {
	cfg := loadConfig()
	if cfg.apiKey == "" || cfg.apiSecret == "" {
		log.Fatal("LIVEKIT_API_KEY and LIVEKIT_API_SECRET must be set")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", cfg.handleToken)
	mux.HandleFunc("POST /webhook", cfg.handleWebhook)
	// Fixes V1: there is no endpoint that returns the secret — it never leaves
	// this process.

	log.Printf("hardened token server on :%s", cfg.port)
	log.Fatal(http.ListenAndServe(":"+cfg.port, cfg.withCORS(mux)))
}

// withCORS allows only the configured frontend origin (fixes the lax wildcard
// posture of the vulnerable variant).
func (c config) withCORS(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", c.frontendOrigin)
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Vary", "Origin")
		if r.Method == http.MethodOptions {
			return
		}
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
