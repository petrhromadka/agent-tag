// Package gateway verifies agent-tag launch proofs on model API requests and
// forwards the requests to the model vendors.
//
// An agent started with "agent-tag run --proxy <gateway URL>" talks to a
// local sidecar that signs every request with an RFC 9421 HTTP Message
// Signature and attaches the proof chain: the signed tag (Agent-Tag-Token),
// an optional device delegation (Agent-Tag-Delegation) and a launch
// certificate (Agent-Tag-Launch). This package is the other end: a Verifier
// checks one request against the chain and answers with a Result (verdict,
// reason and the claims), and two http.Handlers use it. A Proxy forwards the
// request to the upstream of a Route, in observe mode (verdict only logged)
// or require mode (untagged and invalid requests refused). An Authz handler
// only decides, for a front proxy such as Envoy (ext_authz HTTP service) or
// LiteLLM (custom auth hook) that forwards the traffic itself. Both write
// one LogRecord per request to a Logger.
//
// Typical use: keep the trust in a SwapTrust, rebuild it from the owner keys
// and revocation lists on a timer, build a Verifier from it, then serve a
// Proxy:
//
//	trust := new(gateway.SwapTrust)
//	trust.Store(&gateway.Trust{Keys: ownerKeys, Revoked: revoked})
//	v := gateway.NewVerifier(trust.Load, gateway.VerifierOptions{PublicURL: "https://gw.example.com"})
//	p, err := gateway.NewProxy(gateway.ProxyConfig{
//		Verifier: v, Routes: gateway.DefaultRoutes(), Mode: gateway.ModeRequire,
//		Log: gateway.NewLogWriter(os.Stdout),
//	})
//	err = http.ListenAndServe("127.0.0.1:8443", p)
//
// The verdicts are untagged (no proof presented), claim-invalid (a proof that
// fails; Result.Reason says why), verified (a valid proof for a tag of one of
// the gateway's own keys) and other-owner (a valid proof for a tag of
// another trusted owner). The checks, their order and the reasons are
// documented on Verifier.Verify.
//
// What the gateway guarantees is attribution of the traffic that reaches it:
// a request that verifies was signed, within the freshness window and once,
// by the per-launch key of a launch that a trusted owner key (directly or
// through a delegated device key) certified. It does not stop a process that
// bypasses the gateway, and a process of the same account can use the
// sidecar of a launch. See docs/gateway.md for the limits.
//
// Whatever the verdict, the request forwarded upstream never carries the
// proof fields (Signature, Signature-Input, Content-Digest, Agent-Tag-* and
// X-Agent-Tag), hop-by-hop fields or Forwarded fields, and responses are
// copied through unchanged and flushed immediately, so server-sent events
// arrive byte for byte and without buffering.
package gateway
