package main

import (
	"log"
	"net/http"

	"github.com/livekit/protocol/auth"
	"github.com/livekit/protocol/webhook"
)

// handleWebhook is the hardened counterpart. It verifies the LiveKit signature
// (against the API secret) before trusting the event; a forged or unsigned POST
// is rejected. Fixes V5.
func (c config) handleWebhook(w http.ResponseWriter, r *http.Request) {
	provider := auth.NewSimpleKeyProvider(c.apiKey, c.apiSecret)

	evt, err := webhook.ReceiveWebhookEvent(r, provider)
	if err != nil {
		log.Printf("[webhook] rejected unverified event: %v", err)
		http.Error(w, "invalid webhook signature", http.StatusUnauthorized)
		return
	}

	log.Printf("[webhook] verified %q room=%q", evt.GetEvent(), evt.GetRoom().GetName())
	w.WriteHeader(http.StatusOK)
}
