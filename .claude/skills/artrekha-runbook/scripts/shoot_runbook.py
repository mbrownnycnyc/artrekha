"""Screenshot the ARTREKHA screens a first-deployment runbook tells the operator to use, from THROWAWAY
loopback consoles started by Start-ShotConsole.ps1 / start-shot-console.sh. Never point this at a real
console: it saves answers, edits scope and signs.

Usage: python -I shoot_runbook.py <spec.json>

spec.json:
{
  "out_dir": "docs/runbooks/<name>/img",
  "wizard": {                                  # a console started with -Mode wizard
    "base_url": "http://127.0.0.1:18790", "data_dir": "<its data dir, for the setup token>",
    "target": "docker", "docker_context": "default", "iac": "tofu", "artex_src": "/var/lib/artrekha/artex-src",
    "provider": "openai-compatible", "llm_base_url": "http://10.0.0.5:4000/v1", "model": "m",
    "planner_model": "", "fast_model": "", "alias": "artex-worker", "private_model": "", "private_base_url": "",
    "spiderfoot_mode": "bundled", "spiderfoot_address": "", "spiderfoot_user": "sfadmin",
    "tyk_mode": "bundled", "tyk_gateway": "", "tyk_admin_url": "", "tyk_shim_host": "",
    "cell_id": "cell-01", "cell_index": 1, "operator": "op", "approver": "appr",
    "budget": 10, "ttl": 120, "egress_ip": "",
    "previews": ["preflight", "write-config", "iac-plan", "verify"]
  },
  "cell": {                                    # a console started with -Mode cell
    "base_url": "http://127.0.0.1:18791", "operator_token": "...", "approver_token": "...",
    "scope_file": "scope.yaml", "osint_file": "seed-spiderfoot.json",
    "opsec": { "Client contact": "...", ... }, "approver_name": "appr", "rationale": "...",
    "views": ["fleet", "cells", "osi"]         # optional: every console view to shoot after signing
  }
}
Outputs w1-unlock, w2-where, w3-models, w4-osint, w4b-proxy, w5-cell, w6-steps, w7-<step id>... (wizard) and
c1-signin, c2-scope, c3-osint, c4-gates, c5-opsec, c6-risks, c7-sign, c8-lifecycle, v-<view> (cell), cropped.
Fields the operator types are outlined in amber.
"""
import json
import re
import sys
from pathlib import Path

from PIL import Image, ImageChops
from playwright.sync_api import sync_playwright

spec = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
out = Path(spec["out_dir"])
out.mkdir(parents=True, exist_ok=True)
SF_PW = "throwaway-spiderfoot-01"  # throwaway console only
TYK_SECRET = "throwaway-tyk-secret-01"  # throwaway console only
errors: list[str] = []


def crop(path: Path, left: int = 0) -> None:
    im = Image.open(path).convert("RGB")
    w, h = im.size
    bg = im.getpixel((w - 3, h - 3))
    box = ImageChops.difference(im, Image.new("RGB", im.size, bg)).convert("L").point(lambda v: 255 if v > 18 else 0).getbbox()
    if box:
        im.crop((left, 0, min(w, box[2] + 24), min(h, max(380, box[3] + 24)))).save(path, optimize=True)


def mark(*locs) -> None:
    for loc in locs:
        loc.evaluate("e => { e.style.outline = '3px solid #f59e0b'; e.style.outlineOffset = '2px'; }")


def shot(page, name: str, full: bool = False) -> None:
    page.wait_for_timeout(450)
    p = out / f"{name}.png"
    page.screenshot(path=str(p), full_page=full)
    crop(p)
    print("shot", name)


def page_for(browser, base: str):
    p = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.goto(base + "/")
    return p


def field(p, label: str, nth: int = 0):
    """The control of a wizard Field (label.sw-field > span.sw-label + control + hint)."""
    exact = re.compile("^" + re.escape(label) + "$")
    return p.locator("label.sw-field").filter(has=p.locator("span.sw-label", has_text=exact)).nth(nth).locator("input, select, textarea").first


def fill(p, label: str, value, nth: int = 0):
    f = field(p, label, nth)
    f.fill(str(value))
    return f


def wizard(browser, w: dict) -> None:
    base = w["base_url"].rstrip("/")
    token = (Path(w["data_dir"]) / "setup-token").read_text(encoding="utf-8").strip()
    p = page_for(browser, base)
    t = field(p, "Setup token")
    t.wait_for()
    t.fill(token)
    mark(t)
    shot(p, "w1-unlock", full=True)
    p.get_by_role("button", name="Unlock").click()

    p.get_by_text("Where should the fleet run?").wait_for()
    opt = p.locator("button.sw-option", has_text="Docker host" if w.get("target", "docker") == "docker" else "Kubernetes")
    opt.click()
    typed = [opt]
    if w.get("target", "docker") == "docker":
        typed.append(fill(p, "Docker context", w.get("docker_context", "default")))
    iac = field(p, "IaC tool")
    iac.select_option(w.get("iac", "tofu"))
    typed += [iac, fill(p, "ARTEX source folder", w["artex_src"])]
    mark(*typed)
    shot(p, "w2-where", full=True)
    p.get_by_role("button", name="Next").click()

    p.get_by_role("heading", name="Models (LiteLLM)").wait_for()
    litellm_src = w.get("litellm_source", "bundled")
    litellm_card = p.locator("button.sw-option", has_text="Bundled" if litellm_src == "bundled" else "External").first
    litellm_card.click()
    typed = [litellm_card]
    if litellm_src == "external":
        typed.append(fill(p, "LiteLLM URL", w.get("litellm_external_url", "")))
    else:
        prov = field(p, "Provider")
        prov.select_option(w["provider"])
        typed += [prov, fill(p, "Base URL", w.get("llm_base_url", "")), fill(p, "Model (required)", w["model"])]
    if w.get("planner_model"):
        typed.append(fill(p, "Planner model (optional)", w["planner_model"]))
    if w.get("fast_model"):
        typed.append(fill(p, "Fast model (optional)", w["fast_model"]))
    alias = field(p, "Default ARTEX alias")
    alias.select_option(w.get("alias", "artex-worker"))
    typed.append(alias)
    if w.get("private_model"):
        typed += [fill(p, "Model", w["private_model"]), fill(p, "Base URL", w.get("private_base_url", ""), nth=1)]
    mark(*typed)
    shot(p, "w3-models", full=True)
    p.get_by_role("button", name="Next").click()

    p.get_by_role("heading", name="OSINT (SpiderFoot)").wait_for()
    sf_mode = w.get("spiderfoot_mode", "bundled")
    sf_card = p.locator("button.sw-option", has_text="Bundled" if sf_mode == "bundled" else "External").first
    sf_card.click()
    typed = [sf_card]
    if sf_mode == "external":
        typed.append(fill(p, "Server address", w["spiderfoot_address"]))
    typed += [fill(p, "SpiderFoot admin user", w.get("spiderfoot_user", "sfadmin")), fill(p, "SpiderFoot admin password", SF_PW)]
    mark(*typed)
    shot(p, "w4-osint", full=True)
    p.get_by_role("button", name="Next").click()

    p.get_by_role("heading", name="API proxy (Tyk)").wait_for()
    tyk_mode = w.get("tyk_mode", "bundled")
    tyk_card = p.locator("button.sw-option", has_text="Bundled" if tyk_mode == "bundled" else "External").first
    tyk_card.click()
    typed = [tyk_card]
    if tyk_mode == "external":
        typed += [fill(p, "Gateway address (cells call this)", w["tyk_gateway"]), fill(p, "Control API URL", w["tyk_admin_url"]),
                  fill(p, "This host's address, as Tyk reaches it", w["tyk_shim_host"]), fill(p, "Control API secret", TYK_SECRET)]
    mark(*typed)
    shot(p, "w4b-proxy", full=True)
    p.get_by_role("button", name="Next").click()

    p.get_by_role("heading", name="First engagement (cell)").wait_for()
    typed = [fill(p, "Cell ID", w["cell_id"]), fill(p, "Cell number", w["cell_index"]), fill(p, "Operator", w["operator"]),
             fill(p, "Approver", w["approver"]), fill(p, "LLM budget (USD per 30 days)", w["budget"]),
             fill(p, "Engagement TTL (minutes)", w["ttl"]), fill(p, "Declared egress IP (optional)", w.get("egress_ip", ""))]
    mark(*typed)
    shot(p, "w5-cell", full=True)
    p.get_by_role("button", name="Save answers and review steps").click()

    p.locator("ol.sw-steps").wait_for()
    p.wait_for_timeout(1200)
    if p.locator(".sw-errors").count():
        sys.exit("wizard refused the answers: " + p.locator(".sw-errors").inner_text())
    shot(p, "w6-steps", full=True)
    titles = {s["id"]: s for s in p.evaluate("() => fetch('/api/setup/state', {headers: {'x-setup-token': sessionStorage.getItem('artrekha.setupToken') || ''}}).then(r => r.json()).then(v => v.steps.map(s => ({id: s.id, title: s.title})))")}
    for i, sid in enumerate(w.get("previews", []), start=7):
        if sid not in titles:
            errors.append(f"no step {sid} (have {', '.join(titles)})")
            continue
        p.locator("button.sw-step", has_text=titles[sid]["title"]).first.click()
        p.locator(".sw-step-detail h2", has_text=titles[sid]["title"]).wait_for()
        p.wait_for_timeout(900)
        shot(p, f"w{i}-{sid}", full=True)
    p.context.close()


def token_login(browser, base: str, token: str):
    p = page_for(browser, base)
    box = p.get_by_placeholder("Paste operator, approver, or viewer token...")
    box.wait_for()
    box.fill(token)
    return p, box


def cell(browser, c: dict) -> None:
    base = c["base_url"].rstrip("/")
    p, box = token_login(browser, base, c["operator_token"])
    mark(box)
    shot(p, "c1-signin")
    p.get_by_role("button", name="Sign in").click()
    p.wait_for_timeout(1200)


    p.goto(base + "/#admin")
    p.get_by_text("Edit scope (YAML)").click()
    ta = p.locator(".modal textarea, [role=dialog] textarea").first
    ta.wait_for()
    ta.fill(Path(c["scope_file"]).read_text(encoding="utf-8"))
    mark(ta)
    shot(p, "c2-scope")
    save = p.get_by_role("button", name="Save & Re-Evaluate Gates")
    if save.is_enabled():
        save.click()
    else:  # rerun: the console already holds this exact scope
        p.get_by_role("button", name="Cancel").first.click()
    p.wait_for_timeout(1500)

    p.goto(base + "/#gates")
    p.get_by_role("button", name=re.compile(r"^\s*Upload( SpiderFoot Export)?\s*$")).first.click()
    up = p.get_by_placeholder("Paste SpiderFoot JSON array or CSV export...")
    up.fill(Path(c["osint_file"]).read_text(encoding="utf-8"))
    mark(up)
    shot(p, "c3-osint")
    p.get_by_role("button", name="Ingest & Compress").click()
    p.wait_for_timeout(2000)
    shot(p, "c4-gates", full=True)

    if c.get("opsec"):
        p.goto(base + "/#opsec")
        btn = p.get_by_role("button", name="Edit plan")
        if btn.count():
            btn.first.click()
        typed = []
        for label, v in c["opsec"].items():
            f = p.locator(".opsec-form label").filter(has_text=re.compile(r"^\s*" + re.escape(label))).first.locator("input, select, textarea").first
            if f.evaluate("e => e.tagName") == "SELECT":
                f.select_option(str(v))
            else:
                f.fill(str(v))
            typed.append(f)
        mark(*typed)
        shot(p, "c5-opsec", full=True)
        p.get_by_role("button", name="Save plan and discover").click()
        p.wait_for_timeout(2000)
        for _ in range(20):
            acc = p.get_by_role("button", name="Accept risk")
            if not acc.count():
                break
            card = acc.first.locator("xpath=ancestor::*[.//textarea][1]")
            note = card.locator("textarea").first
            if note.count():
                note.fill(c.get("accept_note", "Own lab target; accepted by the operator."))
            acc.first.click()
            p.wait_for_timeout(700)
        p.get_by_text("2. Risk treatment development").first.scroll_into_view_if_needed()
        p.evaluate("() => window.scrollBy(0, -80)")
        shot(p, "c6-risks")
    p.context.close()

    if c.get("approver_token"):
        a, abox = token_login(browser, base, c["approver_token"])
        a.get_by_role("button", name="Sign in").click()
        a.wait_for_timeout(1200)
        a.goto(base + "/#lifecycle")
        a.get_by_role("button", name="Review and sign").click()
        who = a.locator("[role=dialog] input, .modal input").first
        who.fill(c.get("approver_name", "approver"))
        why = a.locator("[role=dialog] textarea, .modal textarea").first
        why.fill(c.get("rationale", "Scope matches the rules of engagement."))
        mark(who, why)
        shot(a, "c7-sign")
        a.get_by_role("button", name="Approve Hash & Enforce nftables").click()
        a.wait_for_timeout(2500)
        a.goto(base + "/#lifecycle")
        a.wait_for_timeout(1500)
        shot(a, "c8-lifecycle", full=True)
        for view in c.get("views", []):
            a.goto(base + "/#" + view)
            a.wait_for_timeout(1300)
            shot(a, "v-" + view, full=True)
        a.context.close()


with sync_playwright() as pw:
    try:
        br = pw.chromium.launch(channel="chrome", headless=True)
    except Exception:  # no Google Chrome: Playwright's own Chromium (playwright install chromium)
        br = pw.chromium.launch(headless=True)
    if spec.get("wizard"):
        wizard(br, spec["wizard"])
    if spec.get("cell"):
        cell(br, spec["cell"])
    br.close()
print("console errors:", errors or "none")
