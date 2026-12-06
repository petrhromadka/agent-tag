"""LiteLLM custom auth hook for agent-tag launch proofs.

Put this file next to the LiteLLM proxy config and name it there:

    general_settings:
      custom_auth: litellm_agent_tag_auth.user_api_key_auth

The hook sends each request LiteLLM receives (method, path, query, headers and
raw body) to an `agent-tag gateway --authz` endpoint and lets the request in
only when the endpoint answers 200. The endpoint verifies the launch proof; in
observe mode it always answers 200 and only logs the verdict.

Settings, from the environment of the LiteLLM proxy:

    AGENT_TAG_AUTHZ_URL      base URL of the authz endpoint
                             (default http://127.0.0.1:8444)
    AGENT_TAG_AUTHZ_TIMEOUT  seconds to wait for it (default 5)

Run the endpoint with --public-url set to the URL the agents sign requests
for (the URL of the LiteLLM proxy as agents reach it), for example:

    agent-tag gateway --authz --listen 127.0.0.1:8444 \
        --public-url https://litellm.example.com --mode require

Spend by tag. Start the endpoint with --upstream-identity header and the
200 answer carries Agent-Tag-Verified-Owner, Agent-Tag-Verified-Tag and
Agent-Tag-Launch. The hook returns them to LiteLLM as

    end_user_id = the tag id          -> LiteLLM_SpendLogs.end_user and the daily
                                         end-user spend (GET /spend/report with
                                         group_by=customer, /customer/info)
    metadata.tags = agent-tag:<tag id>, agent-tag-owner:<owner>
                                       -> request tags (GET /spend/tags)

so spend, tokens and budgets group by the verified tag and owner, not by a
header the client could set. LiteLLM reads end_user_id from what a custom
auth hook returns and never from the request body, so a client cannot
overwrite it with a "user" field. Without --upstream-identity the hook
behaves as before.

Notes:

* This hook replaces LiteLLM's own API key check (custom auth), apart from
  what the hook returns. Add your own key check here when you need one.
* The hook fails closed: when the endpoint cannot be reached the request is
  refused with status 503.
* LiteLLM re-issues the request to the model provider on its own and does not
  forward Signature or Agent-Tag-* fields, so verify at LiteLLM's edge, as
  this hook does.
* Imports follow the LiteLLM custom auth documentation
  (https://docs.litellm.ai/docs/proxy/custom_auth).
"""

import asyncio
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from fastapi import Request
from litellm.proxy._types import ProxyException, UserAPIKeyAuth

AUTHZ_URL = os.environ.get("AGENT_TAG_AUTHZ_URL", "http://127.0.0.1:8444").rstrip("/")
TIMEOUT = float(os.environ.get("AGENT_TAG_AUTHZ_TIMEOUT", "5"))

# Fields that describe this hop, not the original request. Everything else,
# Host and the proof fields included, goes to the endpoint unchanged.
_SKIP = {"connection", "keep-alive", "transfer-encoding", "content-length", "te", "trailer", "upgrade", "accept-encoding"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _check(method: str, target: str, headers: dict, body: bytes):
    """Ask the endpoint. Returns (status, response body, response headers);
    raises OSError when the endpoint cannot be reached."""
    req = urllib.request.Request(AUTHZ_URL + target, data=body or None, headers=headers, method=method)
    try:
        with _opener.open(req, timeout=TIMEOUT) as resp:
            return resp.status, b"", resp.headers
    except urllib.error.HTTPError as err:
        return err.code, err.read(), err.headers


def _identity(answer) -> dict:
    """The verified identity of a 200 answer: the fields of UserAPIKeyAuth
    that make LiteLLM group spend by tag. Empty when the endpoint runs
    without --upstream-identity header (or the request had no valid proof,
    which an observe-mode endpoint also answers 200 to)."""
    tag_id = answer.get("Agent-Tag-Verified-Tag")
    if not tag_id:
        return {}
    owner = urllib.parse.unquote(answer.get("Agent-Tag-Verified-Owner") or "")
    tags = ["agent-tag:" + tag_id]
    if owner:
        tags.append("agent-tag-owner:" + owner)
    return {
        "end_user_id": tag_id,
        "metadata": {
            "tags": tags,
            "agent_tag": {"tag": tag_id, "owner": owner, "launch": answer.get("Agent-Tag-Launch") or ""},
        },
    }


def _message(raw: bytes, status: int) -> str:
    try:
        return json.loads(raw)["error"]["message"]
    except (ValueError, KeyError, TypeError):
        return f"agent-tag gateway: request refused (status {status})"


async def user_api_key_auth(request: Request, api_key: str) -> UserAPIKeyAuth:
    # The request-target exactly as the client sent it: the signature covers
    # the escaped path and query, not the decoded ones.
    raw_path = request.scope.get("raw_path") or request.url.path.encode()
    query = request.scope.get("query_string") or b""
    target = raw_path.decode("latin-1") + ("?" + query.decode("latin-1") if query else "")
    headers = {k: v for k, v in request.headers.items() if k.lower() not in _SKIP}
    body = await request.body()

    try:
        status, raw, answer = await asyncio.to_thread(_check, request.method, target, headers, body)
    except (OSError, urllib.error.URLError) as err:
        raise ProxyException(
            message=f"agent-tag authz endpoint unavailable: {err}",
            type="authentication_error",
            param="api_key",
            code=503,
        )
    if status == 200:
        return UserAPIKeyAuth(api_key=api_key, **_identity(answer))
    raise ProxyException(
        message=_message(raw, status),
        type="authentication_error",
        param="api_key",
        code=status if status in (401, 403, 429, 503) else 401,
    )
