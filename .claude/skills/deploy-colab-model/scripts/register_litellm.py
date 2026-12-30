#!/usr/bin/env python3
# Register / mint / deregister a self-hosted model behind the governed LiteLLM gateway.
# Standard library only. Run isolated: python3 -I register_litellm.py ...
#
# This wires an ephemeral Colab-hosted vLLM endpoint into the existing `artex-private` slot so
# ARTEX reaches it ONLY through the gateway (virtual keys, artex_steer guardrail, budgets, spend log).
# It does not deploy, fetch, or modify model weights; it only points the gateway at an endpoint
# the operator already stood up with the model of their choice. Governance (the artex_steer guardrail)
# applies to whatever model is served, so keep ARTEX_STEER_MODE=enforce.
import argparse
import json
import sys
import urllib.request
import urllib.error


def _call(method, admin, path, master_key, body=None):
    url = admin.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + master_key)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()}
    except urllib.error.URLError as e:
        return 0, {"error": str(e)}


def add_model(a):
    body = {
        "model_name": "artex-private",
        "litellm_params": {
            "model": a.model,
            "api_base": a.base_url.rstrip("/"),
            "api_key": a.serve_key,
        },
        "model_info": {"mode": "chat", "self_hosted": True},
    }
    code, resp = _call("POST", a.admin, "/model/new", a.master_key, body)
    print("add-model:", code, json.dumps(resp))
    return 0 if code == 200 else 1


def mint_key(a):
    body = {
        "key_alias": a.cell,
        "models": a.models.split(","),
        "rpm_limit": a.rpm,
        "max_budget": a.budget,
        "budget_duration": a.budget_duration,
    }
    code, resp = _call("POST", a.admin, "/key/generate", a.master_key, body)
    # Print only the key and alias; do not dump the whole object into logs.
    key = resp.get("key", "") if isinstance(resp, dict) else ""
    print("mint-key:", code, json.dumps({"key_alias": a.cell, "key": key}))
    return 0 if code == 200 else 1


def deregister(a):
    code, info = _call("GET", a.admin, "/model/info", a.master_key)
    if code != 200:
        print("deregister: could not list models:", code, json.dumps(info))
        return 1
    ids = []
    for m in (info.get("data", []) if isinstance(info, dict) else []):
        if m.get("model_name") == a.model_name:
            mid = (m.get("model_info") or {}).get("id")
            if mid:
                ids.append(mid)
    if not ids:
        print("deregister: no deployment named", a.model_name)
        return 0
    rc = 0
    for mid in ids:
        code, resp = _call("POST", a.admin, "/model/delete", a.master_key, {"id": mid})
        print("deregister:", a.model_name, mid, code, json.dumps(resp))
        rc = rc or (0 if code == 200 else 1)
    return rc


def main():
    p = argparse.ArgumentParser(description="Register a self-hosted model behind the governed LiteLLM gateway.")
    sub = p.add_subparsers(dest="cmd")

    # default subcommand is add-model; allow calling with no subcommand too
    for name in ("add-model", None):
        ap = sub.add_parser(name) if name else None
        if ap is None:
            continue
        ap.add_argument("--admin", required=True)
        ap.add_argument("--master-key", required=True)
        ap.add_argument("--base-url", required=True)
        ap.add_argument("--model", default="openai/qwen-private")
        ap.add_argument("--serve-key", required=True)
        ap.set_defaults(func=add_model)

    mk = sub.add_parser("mint-key")
    mk.add_argument("--admin", required=True)
    mk.add_argument("--master-key", required=True)
    mk.add_argument("--cell", required=True)
    mk.add_argument("--models", default="artex-private")
    mk.add_argument("--rpm", type=int, default=60)
    mk.add_argument("--budget", type=float, default=50)
    mk.add_argument("--budget-duration", default="30d")
    mk.set_defaults(func=mint_key)

    dr = sub.add_parser("deregister")
    dr.add_argument("--admin", required=True)
    dr.add_argument("--master-key", required=True)
    dr.add_argument("--model-name", default="artex-private")
    dr.set_defaults(func=deregister)

    # Allow the bare (add-model) form: if first arg looks like a flag, inject add-model.
    argv = sys.argv[1:]
    if argv and argv[0].startswith("-"):
        argv = ["add-model"] + argv
    a = p.parse_args(argv)
    if not getattr(a, "func", None):
        p.print_help()
        return 2
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())
