// Command sample-agent stands for an AI agent in the examples and the demo
// lab: it sends one message to a model API and prints the answer, which is
// all an agent needs to be seen by the agent-tag gateway.
//
// It finds the API the way the real agents do. Launched with
// "agent-tag run --proxy <gateway>", the launcher sets ANTHROPIC_BASE_URL (and
// OPENAI_BASE_URL) to its signing sidecar, and the sidecar signs the request.
// Started without the launcher, it uses the variable as it is and sends an
// unsigned request, which a gateway in require mode refuses. The API key is
// a fake one, so nothing real is ever sent.
//
// With --idle D it calls no API and just stays alive for D, as a stand-in
// for a long running agent such as Claude Code or Codex: the examples copy
// the binary to a file named "claude" or "codex" so that "agent-tag scan"
// recognizes it as that agent.
//
// Usage: sample-agent [--api anthropic|openai] [--prompt TEXT] [--idle DURATION]
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	api := flag.String("api", "anthropic", "API to call: anthropic (Messages) or openai (chat completions)")
	prompt := flag.String("prompt", "Say hello.", "the message to send")
	idle := flag.Duration("idle", 0, "do not call an API: stay alive for this long, like a long running agent")
	flag.Parse()
	if *idle > 0 {
		os.Exit(stayAlive(*idle))
	}
	os.Exit(run(*api, *prompt))
}

// stayAlive prints who the agent runs as and waits until the duration is over
// or the process is asked to stop.
func stayAlive(d time.Duration) int {
	fmt.Printf("sample-agent: %s, idle for %s\n", whoAmI(), d)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case <-time.After(d):
	case <-stop:
	}
	return 0
}

func whoAmI() string {
	if id := os.Getenv("AGENT_TAG_ID"); id != "" {
		return "running under tag " + id
	}
	return "running under no tag (not started by agent-tag)"
}

func run(api, prompt string) int {
	var url, body string
	headers := map[string]string{"content-type": "application/json", "x-api-key": "sk-demo-not-a-real-key"}
	switch api {
	case "anthropic":
		base := os.Getenv("ANTHROPIC_BASE_URL")
		if base == "" {
			fmt.Fprintln(os.Stderr, "sample-agent: ANTHROPIC_BASE_URL is not set: start it with 'agent-tag run --proxy <gateway> -- sample-agent', or set the variable to a gateway URL")
			return 2
		}
		url = strings.TrimRight(base, "/") + "/v1/messages"
		headers["anthropic-version"] = "2023-06-01"
		body = mustJSON(map[string]any{"model": "claude-demo", "max_tokens": 64,
			"messages": []map[string]string{{"role": "user", "content": prompt}}})
	case "openai":
		base := os.Getenv("OPENAI_BASE_URL")
		if base == "" {
			fmt.Fprintln(os.Stderr, "sample-agent: OPENAI_BASE_URL is not set: start it with 'agent-tag run --proxy <gateway> -- sample-agent --api openai'")
			return 2
		}
		url = strings.TrimRight(base, "/") + "/chat/completions"
		headers["authorization"] = "Bearer sk-demo-not-a-real-key"
		body = mustJSON(map[string]any{"model": "gpt-demo",
			"messages": []map[string]string{{"role": "user", "content": prompt}}})
	default:
		fmt.Fprintf(os.Stderr, "sample-agent: unknown --api %q (anthropic or openai)\n", api)
		return 2
	}

	fmt.Printf("sample-agent: %s\n", whoAmI())
	fmt.Printf("sample-agent: POST %s\n", redact(url))

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewBufferString(body)) //nolint:gosec,noctx // the URL is the API base that the launcher or the caller named, as for any agent; one short request needs no context
	if err != nil {
		fmt.Fprintf(os.Stderr, "sample-agent: %v\n", err)
		return 1
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req) //nolint:gosec // see above: the URL is the caller's choice
	if err != nil {
		fmt.Fprintf(os.Stderr, "sample-agent: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		fmt.Printf("sample-agent: refused with HTTP %d: %s\n", resp.StatusCode, errorMessage(data))
		return 1
	}
	fmt.Printf("sample-agent: HTTP 200, the model says: %s\n", answer(data))
	return 0
}

// redact hides the random path secret of the sidecar's base URL, which is
// the first path segment, so that a recording or a log does not show it.
func redact(url string) string {
	i := strings.Index(url, "://")
	if i < 0 {
		return url
	}
	rest := url[i+3:]
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return url
	}
	path := strings.SplitN(rest[slash+1:], "/", 2)
	if len(path) != 2 || len(path[0]) < 16 {
		return url
	}
	return url[:i+3] + rest[:slash] + "/<secret>/" + path[1]
}

func answer(data []byte) string {
	var m struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(data, &m) == nil {
		if len(m.Content) > 0 {
			return m.Content[0].Text
		}
		if len(m.Choices) > 0 {
			return m.Choices[0].Message.Content
		}
	}
	return strings.TrimSpace(string(data))
}

func errorMessage(data []byte) string {
	var m struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &m) == nil && m.Error.Message != "" {
		return m.Error.Message
	}
	return strings.TrimSpace(string(data))
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}
