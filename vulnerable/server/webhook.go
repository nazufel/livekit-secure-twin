package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
)

// webhookEvent is a minimal shape of a LiveKit webhook payload.
type webhookEvent struct {
	Event string `json:"event"`
	Room  struct {
		Name string `json:"name"`
	} `json:"room"`
	Participant struct {
		Identity string `json:"identity"`
	} `json:"participant"`
}

// handleWebhook is V5: it parses and acts on webhook events WITHOUT verifying the
// signature. Anyone who can reach this endpoint can forge events (room_started,
// participant_joined, ...) and trigger whatever this handler does — in a real app
// that might provision resources, start a recording, notify, or bill a customer.
func (c config) handleWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	var evt webhookEvent
	if err := json.Unmarshal(body, &evt); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	// Trusted blindly — no signature check.
	log.Printf("[webhook] acting on %q room=%q participant=%q (signature NOT verified)",
		evt.Event, evt.Room.Name, evt.Participant.Identity)
	w.WriteHeader(http.StatusOK)
}
