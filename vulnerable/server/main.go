// Command server is the INTENTIONALLY INSECURE token service for the demo.
//
// Do not deploy this. Every handler demonstrates a real LiveKit auth mistake
// (V1–V6, see FINDINGS.md); hardened/server is the same service done correctly.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
)

type config struct {
	livekitURL string
	apiKey     string
	apiSecret  string
	port       string
}

func loadConfig() config {
	c := config{
		livekitURL: os.Getenv("LIVEKIT_URL"),
		apiKey:     os.Getenv("LIVEKIT_API_KEY"),
		apiSecret:  os.Getenv("LIVEKIT_API_SECRET"),
		port:       os.Getenv("TOKEN_SERVER_PORT"),
	}
	if c.port == "" {
		c.port = "8080"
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
	// V1: hands the API key AND secret to anyone who asks, so the browser can
	// "mint its own tokens." Anyone who loads the page can now forge any token.
	mux.HandleFunc("GET /config", cfg.handleConfig)

	log.Printf("[INSECURE] vulnerable token server on :%s — do not deploy", cfg.port)
	log.Fatal(http.ListenAndServe(":"+cfg.port, withCORS(mux)))
}

// handleConfig is V1: it leaks the signing secret to the client.
func (c config) handleConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"url":       c.livekitURL,
		"apiKey":    c.apiKey,
		"apiSecret": c.apiSecret, // the cardinal sin — the signing secret leaves the server
	})
}

// withCORS allows any origin — convenient for a demo, and part of the lax posture.
func withCORS(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "*")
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
