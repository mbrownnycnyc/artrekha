---
name: deploy-colab-model
description: Infrastructure-as-code to deploy an operator-selected open-weights model on a Google Colab GPU as an OpenAI-compatible inference endpoint, tunnel it out, and register it behind the governed LiteLLM gateway as the artex-private deployment. Use when a cell's OPSEC plan needs an in-house / self-hosted reasoning model for ARTEX instead of a third-party provider. The operator chooses the model; the skill never creates, fine-tunes, downloads-and-modifies, or abliterates weights, and the gateway's governance applies to whatever model is served.
---

# Deploy a Colab-hosted model behind the governed gateway

Infrastructure-as-code that provisions a self-hosted reasoning endpoint for the ARTEX fleet on an
ephemeral Google Colab GPU, and wires it into the existing `artex-private` slot of the governed
LiteLLM gateway. It is deployment plumbing: the operator picks the model, the skill stands up the
serving infrastructure. The typical reason to self-host is **data residency / OPSEC** -- keeping
target data off third-party providers.

What it produces:

- a running OpenAI-compatible server (vLLM) on Colab serving the operator's chosen model;
- a public HTTPS URL for it (cloudflared quick tunnel);
- the model registered in LiteLLM as `artex-private`, so every call still carries a per-cell virtual
  key, the `artex_steer` guardrail, budgets, rate limits and spend logging, with third-party message
  logging off.

## What this skill is (and is not)

- **Deployment IaC, model-agnostic.** The operator selects the model with `MODEL_ID` -- any
  OpenAI-servable open-weights build (default `Qwen/Qwen2.5-7B-Instruct-AWQ`). The skill stands up
  the serving infrastructure and the gateway wiring; it is not tied to any one model.
- **It never creates or alters weights.** The skill does not abliterate, "decensor", fine-tune, or
  otherwise modify a model, and it contains no recipe for doing so. It serves whatever published
  weights you point it at, unchanged. Obtaining or modifying a model is out of scope and not provided
  here.
- **Governance applies to whatever is served.** The endpoint is only ever reached through the LiteLLM
  gateway as `artex-private`: per-cell virtual key, budgets, spend log, and the `artex_steer` guardrail.
  Cells never get the raw Colab URL or its serve key. If the operator deploys a model with reduced
  safety behaviour, the gateway guardrail (keep `ARTEX_STEER_MODE=enforce`) is the remaining runtime
  control -- do not also disable it.
- **The refusal-retry fallback is a routing choice.** The gateway may be configured to fall back to
  `artex-private` on a `ContentPolicyViolationError`. That is a routing decision the operator owns; the
  `artex_steer` guardrail still inspects the result either way.
- **Ephemeral by design.** Colab runtimes and quick tunnels are disposable. Treat the endpoint as
  short-lived; deregister it from LiteLLM when the runtime ends.

## Inputs

Find these in the conversation or workspace before asking:

- the LiteLLM admin base URL and `LITELLM_MASTER_KEY` (shared stack: `deploy/fleet/shared/litellm/`);
- the model id to serve (default `Qwen/Qwen2.5-7B-Instruct-AWQ`, which fits a single L4/T4-class GPU);
- which cell(s) should be allowed to use it (for the virtual key allowlist).

## Workflow

1. **Open the notebook** `notebook/colab_serve_qwen.ipynb` in Google Colab, on a GPU runtime
   (Runtime > Change runtime type > GPU). Confirm the GPU with the first cell.

2. **Set parameters** in the notebook's parameters cell: `MODEL_ID`, `SERVED_NAME=qwen-private`,
   and a strong random `SERVE_KEY` (the notebook generates one if left blank).

3. **Serve.** Run the install + serve cells. vLLM starts an OpenAI-compatible server on `:8000`
   requiring `SERVE_KEY`. The notebook then starts a cloudflared quick tunnel and prints:
   - `PRIVATE_LLM_BASE_URL` (the public `https://...trycloudflare.com/v1`)
   - `PRIVATE_LLM_MODEL`   (`openai/qwen-private`)
   - `PRIVATE_LLM_API_KEY` (`SERVE_KEY`)

4. **Register behind the gateway.** On the workstation, run:

    ```sh
    scripts/register_litellm.py \
      --admin https://<host>:4000 --master-key "$LITELLM_MASTER_KEY" \
      --base-url "<PRIVATE_LLM_BASE_URL>" --model openai/qwen-private --serve-key "<SERVE_KEY>"
    ```

   This hot-adds (or updates) the `artex-private` model via LiteLLM `POST /model/new` -- no restart.
   Alternatively, set `PRIVATE_LLM_BASE_URL` / `PRIVATE_LLM_MODEL` / `PRIVATE_LLM_API_KEY` in the
   shared stack's environment and restart LiteLLM.

5. **Mint a cell key (if needed)** scoped to this model:

    ```sh
    scripts/register_litellm.py mint-key \
      --admin https://<host>:4000 --master-key "$LITELLM_MASTER_KEY" \
      --cell cell-01 --models artex-private --rpm 60 --budget 50
    ```

6. **Verify through the gateway, never directly:**

    ```sh
    scripts/healthcheck.sh https://<host>:4000 <cell-virtual-key> artex-private
    ```

   A 200 with a completion confirms the governed path works. If the chosen model is safety-tuned,
   also confirm `artex_steer` is in `enforce` and that a clearly-harmful prompt is handled as expected
   -- a model with reduced guardrails makes the gateway guardrail the only remaining control.

7. **Record it** in the engagement's runbook / architecture notes: the model id that was deployed, the
   gateway slot (`artex-private`), the guardrail mode, and the teardown time.

8. **Tear down.** Stop the Colab runtime (frees the GPU and kills the tunnel) and deregister:

    ```sh
    scripts/register_litellm.py deregister \
      --admin https://<host>:4000 --master-key "$LITELLM_MASTER_KEY" --model-name artex-private
    ```

## Notes

- Free-tier Colab (T4) can serve ~3B-7B AWQ/GPTQ builds; larger models need L4/A100 (Colab Pro).
- cloudflared quick tunnels have no auth of their own -- the `SERVE_KEY` on vLLM is what protects the
  endpoint. Keep it out of logs and out of cells.
- If LiteLLM is unreachable, ARTEX simply has no model and stops. That fail-closed behaviour is intended.
