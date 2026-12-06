// Command fake-model-api stands for a model provider in the examples and the
// demo lab: it answers the Anthropic Messages API and the OpenAI chat
// completions API with a fixed text, never calls anything and checks no
// credentials, so nothing in a demo needs a real API key or reaches the
// internet.
//
// For every request it prints one line to standard output: the method and
// path, and which agent-tag fields reached it. Behind the agent-tag gateway
// that is none, because the gateway removes the proof (Signature,
// Signature-Input, Content-Digest and Agent-Tag-*) before it forwards a
// request; the line is how a demo shows that the "provider" never sees it.
//
// Usage: fake-model-api [--listen 127.0.0.1:9000]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"
)

const reply = "Hello from the fake model API. No model ran and no real API key was used."

func main() {
	listen := flag.String("listen", "127.0.0.1:9000", "address to listen on")
	flag.Parse()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", *listen)
	if err != nil {
		log.Fatalf("fake-model-api: %v", err)
	}
	srv := &http.Server{Handler: handler(os.Stdout), ReadHeaderTimeout: 10 * time.Second}
	fmt.Printf("fake-model-api: listening on http://%s (Anthropic /v1/messages, OpenAI /v1/chat/completions)\n", ln.Addr())

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); err != http.ErrServerClosed {
		log.Fatalf("fake-model-api: %v", err)
	}
}

func handler(out io.Writer) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("POST /v1/messages", func(w http.ResponseWriter, r *http.Request) {
		note(out, r)
		var req struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		if !decode(w, r, &req) {
			return
		}
		model := orDefault(req.Model, "fake-model")
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_fake\",\"type\":\"message\",\"role\":\"assistant\",\"model\":%q,\"content\":[],\"usage\":{\"input_tokens\":8,\"output_tokens\":1}}}\n\n", model)
			fmt.Fprintf(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":%q}}\n\n", reply)
			fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			return
		}
		writeJSON(w, map[string]any{
			"id": "msg_fake", "type": "message", "role": "assistant", "model": model,
			"content":     []map[string]string{{"type": "text", "text": reply}},
			"stop_reason": "end_turn",
			"usage":       map[string]int{"input_tokens": 8, "output_tokens": 14},
		})
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		note(out, r)
		var req struct {
			Model string `json:"model"`
		}
		if !decode(w, r, &req) {
			return
		}
		writeJSON(w, map[string]any{
			"id": "chatcmpl-fake", "object": "chat.completion", "model": orDefault(req.Model, "fake-model"),
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop",
				"message": map[string]string{"role": "assistant", "content": reply}}},
			"usage": map[string]int{"prompt_tokens": 8, "completion_tokens": 14, "total_tokens": 22},
		})
	})
	return mux
}

// note prints the request line. The agent-tag fields it lists are the names
// only, never values.
func note(out io.Writer, r *http.Request) {
	var seen []string
	for name := range r.Header {
		switch l := strings.ToLower(name); {
		case l == "signature", l == "signature-input", l == "content-digest", l == "x-agent-tag", strings.HasPrefix(l, "agent-tag-"):
			seen = append(seen, l)
		}
	}
	sort.Strings(seen)
	fields := "none"
	if len(seen) > 0 {
		fields = strings.Join(seen, ", ")
	}
	fmt.Fprintf(out, "fake-model-api: %s %s - agent-tag fields seen: %s\n", r.Method, r.URL.Path, fields)
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v); err != nil {
		http.Error(w, `{"type":"error","error":{"type":"invalid_request_error","message":"body is not JSON"}}`, http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
