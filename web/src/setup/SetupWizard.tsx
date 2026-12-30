import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BicorneIcon } from "../components/BicorneIcon";
import { AlertTriangle, Check, ChevronRight, Circle, Copy, ExternalLink, KeyRound, Loader2, Package, Play, RotateCw, Server, ShieldCheck, Boxes, X } from "lucide-react";
import {
  getSetupToken,
  setSetupToken,
  setupApi,
  SetupApiError,
  type LlmProvider,
  type SetupAnswers,
  type SetupStepView,
  type SetupView,
  type StepPreview
} from "./setupApi";

type Stage = "unlock" | "where" | "models" | "osint" | "proxy" | "cell" | "deploy" | "done";

const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

// Same rules as validateTyk/validateUserSecrets on the server, so the page stops before saving.
function tykPageErrors(a: SetupAnswers, secret: string, secretSaved: boolean): string[] {
  if (a.tyk.mode !== "external") return [];
  if (a.target === "kubernetes") return ["An external Tyk is supported on the Docker target only; choose Bundled for Kubernetes"];
  const errs: string[] = [];
  const m = /^(?:https?:\/\/)?([\d.]+)(?::(\d{1,5}))?\/?$/.exec(a.tyk.gatewayAddress.trim());
  const port = m?.[2] ? Number(m[2]) : 8080;
  if (!m || !IPV4_RE.test(m[1]) || port < 1 || port > 65535) {
    errs.push("Tyk gateway address must be an IPv4 address with optional :port (default 8080), e.g. 192.0.2.50:8080; cells have no DNS");
  } else if (m[1].startsWith("10.77.")) {
    errs.push("Tyk gateway address must not be in 10.77.x.x (ARTREKHA's internal MCP network)");
  }
  if (!/^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?\/?$/.test(a.tyk.adminUrl.trim())) errs.push("Tyk control API URL must be http(s)://host[:port], e.g. http://192.0.2.50:9696");
  if (!IPV4_RE.test(a.tyk.shimHost.trim())) errs.push("This host's address (as Tyk reaches it) must be an IPv4 address, e.g. 192.0.2.130");
  if (secret ? /[\s$#'"`\\]/.test(secret) : !secretSaved) {
    errs.push("Enter the external Tyk's control API secret (its 'secret' setting), without spaces or any of $ # ' \" ` \\");
  }
  return errs;
}

const PROVIDERS: Array<{ id: LlmProvider; label: string; base: string; keyHint: string }> = [
  { id: "anthropic", label: "Anthropic", base: "https://api.anthropic.com", keyHint: "Anthropic requires an API key (x-api-key)." },
  { id: "openai", label: "OpenAI", base: "https://api.openai.com/v1", keyHint: "OpenAI requires an API key (Bearer)." },
  { id: "openai-compatible", label: "OpenAI-compatible (vLLM, Ollama, a LiteLLM proxy, ...)", base: "", keyHint: "Only if your server checks one (sent as Bearer)." }
];

const VAULT_ENV_DISPLAY = "env var ARTREKHA_VAULT_SECRETS_VOLUME is configured";

const STAGES: Array<{ id: Stage; label: string }> = [
  { id: "unlock", label: "Unlock" },
  { id: "where", label: "Where to deploy" },
  { id: "models", label: "Models (LiteLLM)" },
  { id: "osint", label: "OSINT (SpiderFoot)" },
  { id: "proxy", label: "API proxy (Tyk)" },
  { id: "cell", label: "First engagement" },
  { id: "deploy", label: "Deploy" },
  { id: "done", label: "Hand off" }
];

function Field(props: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="sw-field">
      <span className="sw-label">{props.label}</span>
      {props.children}
      {props.hint && <span className="sw-hint">{props.hint}</span>}
    </label>
  );
}

function StatusIcon({ status }: { status: SetupStepView["status"] }) {
  if (status === "ok") return <Check size={14} className="text-emerald" />;
  if (status === "failed") return <X size={14} className="text-red" />;
  if (status === "running") return <Loader2 size={14} className="sw-spin text-amber" />;
  return <Circle size={12} className="muted" />;
}

function CopyButton({ value }: { value: string }) {
  const [done, setDone] = useState(false);
  const copy = () => {
    const write = navigator.clipboard?.writeText(value);
    if (write) {
      void write.then(() => { setDone(true); setTimeout(() => setDone(false), 1500); })
        .catch(() => fallbackCopy(value, setDone));
    } else {
      fallbackCopy(value, setDone);
    }
  };
  return (
    <button type="button" className="btn btn-sm" onClick={copy}>
      {done ? <Check size={12} /> : <Copy size={12} />} {done ? "Copied" : "Copy"}
    </button>
  );
}

function fallbackCopy(text: string, setDone: (v: boolean) => void) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  document.body.removeChild(ta);
  setDone(true);
  setTimeout(() => setDone(false), 1500);
}

// Where the one-time setup token can be found, as reported by /api/setup/status.
type TokenWhere = { file: string | null; hostFile: string | null; container: boolean };

function TokenHelp({ where }: { where: TokenWhere }) {
  const { file, hostFile, container } = where;
  return (
    <>
      <p>
        When the console started it printed a one-time setup token. Copy the line <code>ARTREKHA setup token: ...</code> from
        the console log:
      </p>
      <ul className="small">
        <li>Docker: <code>docker logs artrekha</code> (or the name of your console container).</li>
        <li>Synology: Container Manager &gt; Container &gt; artrekha &gt; Log.</li>
        <li>systemd / NixOS service: <code>journalctl -u &lt;unit&gt;</code> (for example <code>docker-artrekha</code>).</li>
      </ul>
      {file ? (
        <p>
          It is also in a file
          {hostFile ? <>: on the host at <code>{hostFile}</code> (inside the container: <code>{file}</code>).</>
            : container ? <> inside the container at <code>{file}</code>; read it with <code>docker exec artrekha cat {file}</code>, or on the host in the folder bound to <code>{file.replace(/\/[^/]+$/, "")}</code>.</>
            : <> at <code>{file}</code>.</>}
        </p>
      ) : (
        <p>It is also in the file <code>setup-token</code> in the console data folder.</p>
      )}
      <p className="small muted">
        {container
          ? "No token is needed only for requests from inside the container itself. Browsers on the Docker host still need it, because their requests arrive through the Docker network, not loopback."
          : "No token is needed when the browser runs on the console's own machine (http://127.0.0.1)."}
        {" "}The token is deleted when setup finishes.
      </p>
    </>
  );
}

export function SetupWizard({ onExit }: { onExit: () => void }) {
  const [stage, setStage] = useState<Stage>(getSetupToken() ? "where" : "unlock");
  const [tokenInput, setTokenInput] = useState("");
  const [view, setView] = useState<SetupView | null>(null);
  const [answers, setAnswers] = useState<SetupAnswers | null>(null);
  const [modelKey, setModelKey] = useState("");
  const [sfPassword, setSfPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [tykSecret, setTykSecret] = useState("");
  const [modelChoices, setModelChoices] = useState<string[]>([]);
  const [modelsNote, setModelsNote] = useState("");
  const [errors, setErrors] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState<string>("preflight");
  const [preview, setPreview] = useState<StepPreview | null>(null);
  const [tokenWhere, setTokenWhere] = useState<TokenWhere>({ file: null, hostFile: null, container: false });

  // The real token path comes from the server so the hint matches the deployment (never hard-coded).
  useEffect(() => {
    void setupApi.status()
      .then((s) => setTokenWhere({ file: s.tokenFile ?? null, hostFile: s.hostTokenFile ?? null, container: !!s.container }))
      .catch(() => undefined);
  }, []);
  const fail = (err: unknown) => {
    if (err instanceof SetupApiError) {
      if (err.status === 401) {
        setSetupToken("");
        setStage("unlock");
      }
      setErrors(err.errors.length > 0 ? err.errors : [err.message]);
    } else setErrors([err instanceof Error ? err.message : String(err)]);
  };

  const refresh = useCallback(async () => {
    const v = await setupApi.state();
    setView(v);
    setAnswers((cur) => {
      const a = cur ?? v.answers;
      if (a && !a.fallback) a.fallback = { enabled: false, baseUrl: "", model: "", maxRetries: 2 };
      if (a && !a.docker.cellSubnetBase) a.docker = { ...a.docker, cellSubnetBase: "10.78.0.0/24" };
      if (a && a.docker.cellSubnetBase && /^\d{1,3}\.\d{1,3}$/.test(a.docker.cellSubnetBase)) a.docker = { ...a.docker, cellSubnetBase: `${a.docker.cellSubnetBase}.0.0/24` };
      if (a && !a.models.source) a.models = { ...a.models, source: "bundled", externalUrl: "" };
      if (a && !a.tyk) a.tyk = { mode: "bundled", gatewayAddress: "", adminUrl: "", shimHost: "" };
      return a;
    });
    return v;
  }, []);

  useEffect(() => {
    if (stage !== "unlock") void refresh().catch(fail);
  }, [stage === "unlock"]); // eslint-disable-line react-hooks/exhaustive-deps

  // Poll while a step runs.
  useEffect(() => {
    if (!view?.running) return;
    const t = setInterval(() => void refresh().catch(fail), 2000);
    return () => clearInterval(t);
  }, [view?.running, refresh]);

  const loadPreview = useCallback(async (id: string) => {
    setSelected(id);
    setPreview(null);
    try {
      setPreview(await setupApi.preview(id));
    } catch (err) {
      fail(err);
    }
  }, []);

  useEffect(() => {
    if (stage === "deploy") void loadPreview(selected);
  }, [stage, view?.running]); // eslint-disable-line react-hooks/exhaustive-deps

  const set = <K extends keyof SetupAnswers>(key: K, value: SetupAnswers[K]) => setAnswers((a) => (a ? { ...a, [key]: value } : a));

  const unlock = async () => {
    setBusy(true);
    setErrors([]);
    try {
      await setupApi.verify(tokenInput.trim());
      setSetupToken(tokenInput.trim());
      setStage("where");
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const vaultManaged = Boolean(view?.vaultSecretsVolume);

  // Ask the chosen upstream which models it serves; the typed key (or the saved one) authenticates.
  const loadModels = async () => {
    if (!answers) return;
    setBusy(true);
    setModelsNote("");
    try {
      const out = await setupApi.listModels(answers.models.provider, answers.models.baseUrl, vaultManaged ? undefined : modelKey);
      setModelChoices(out.models);
      setModelsNote(out.models.length ? `${out.models.length} models found.` : "The endpoint listed no models; type the model id.");
    } catch (err) {
      setModelChoices([]);
      setModelsNote(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const save = async (next: Stage) => {
    if (!answers) return;
    setBusy(true);
    setErrors([]);
    try {
      const v = await setupApi.saveAnswers(answers, {
        modelApiKey: vaultManaged ? undefined : modelKey || undefined,
        spiderfootPassword: sfPassword || undefined,
        privateLlmApiKey: vaultManaged ? undefined : privateKey || undefined,
        tykAdminSecret: answers.tyk.mode === "external" ? tykSecret || undefined : undefined
      });
      setView(v);
      setModelKey("");
      setSfPassword("");
      setPrivateKey("");
      setTykSecret("");
      setStage(next);
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const runSelected = async () => {
    if (!preview) return;
    setBusy(true);
    setErrors([]);
    try {
      await setupApi.run(preview.id, preview.previewHash);
      await refresh();
    } catch (err) {
      fail(err);
      void loadPreview(preview.id);
    } finally {
      setBusy(false);
    }
  };

  // One click deploys: run every step that has not passed, in order, and stop at the first failure
  // (or a blocked step). Each run still confirms the exact preview hash the server showed.
  const [autoRun, setAutoRun] = useState(false);
  const stopAfterStep = useRef(false);
  const waitForStep = async (id: string): Promise<SetupStepView | undefined> => {
    for (;;) {
      await new Promise((r) => setTimeout(r, 2000));
      const v = await refresh();
      const st = v.steps.find((s) => s.id === id);
      if (!v.running && st && st.status !== "running") return st;
    }
  };
  const runAll = async () => {
    stopAfterStep.current = false;
    setAutoRun(true);
    setBusy(true);
    setErrors([]);
    try {
      let v = await refresh();
      for (;;) {
        const next = v.steps.find((s) => s.status !== "ok");
        if (!next) {
          setStage("done");
          break;
        }
        setSelected(next.id);
        const pv = await setupApi.preview(next.id);
        setPreview(pv);
        if (pv.blockedBy) {
          setErrors([`Stopped at "${pv.title}": ${pv.blockedBy}`]);
          break;
        }
        if (stopAfterStep.current) {
          setErrors(["Deploy cancelled before the next step started."]);
          break;
        }
        await setupApi.run(pv.id, pv.previewHash);
        await refresh();
        const done = await waitForStep(pv.id);
        if (stopAfterStep.current) {
          setErrors([`Deploy cancelled at "${pv.title}". Press Continue deploy to resume from there.`]);
          break;
        }
        if (done?.status !== "ok") {
          setErrors([`Stopped: "${pv.title}" failed. Read its output below, fix the cause, then press Retry and continue.`]);
          break;
        }
        v = await refresh();
      }
    } catch (err) {
      fail(err);
    } finally {
      setAutoRun(false);
      setBusy(false);
    }
  };

  // Cancel stops everything where it is: the running command is terminated on the server and no
  // later step starts. Steps that already passed stay passed.
  const cancelDeploy = async () => {
    const step = view?.running ? steps.find((s) => s.id === view.running)?.title ?? view.running : null;
    const msg = step
      ? `Cancel the deploy now? "${step}" is stopped where it is (a running apply saves its state), and no further step runs.`
      : "Cancel the deploy? No further step will run.";
    if (!window.confirm(msg)) return;
    stopAfterStep.current = true;
    try {
      if (view?.running) await setupApi.cancel();
      await refresh();
    } catch (err) {
      fail(err);
    }
  };

  const finish = async () => {
    setBusy(true);
    try {
      await setupApi.complete();
      // Keep the token in this tab: creating the first admin (next screen) needs it off-loopback.
      onExit();
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const skip = async () => {
    if (!window.confirm("Skip setup and open the console with demo data? You can reopen setup later by restarting the console with ARTREKHA_SETUP_WIZARD=reopen.")) return;
    try {
      await setupApi.skip();
    } catch {
      // Not unlocked: just leave the wizard for this session.
    }
    onExit();
  };

  const steps = view?.steps ?? [];
  const selectedStep = steps.find((s) => s.id === selected);
  const allOk = steps.length > 0 && steps.every((s) => s.status === "ok");
  const selectedIndex = steps.findIndex((s) => s.id === selected);
  const nextStep = selectedIndex >= 0 ? steps[selectedIndex + 1] : undefined;
  const selectedOk = selectedStep?.status === "ok";
  const proceed = () => {
    if (!nextStep) return;
    void loadPreview(nextStep.id);
    document.querySelector(".sw-step-detail")?.scrollIntoView({ block: "start", behavior: "smooth" });
  };
  const stageIdx = STAGES.findIndex((s) => s.id === stage);
  const answersSaved = view?.status === "IN_PROGRESS" || view?.status === "COMPLETE";

  const stepper = useMemo(
    () => (
      <ol className="sw-stages">
        {STAGES.map((s, i) => (
          <li key={s.id} className={s.id === stage ? "current" : i < stageIdx ? "done" : ""}>
            <span className="sw-stage-num">{i < stageIdx ? <Check size={12} /> : i + 1}</span>
            {s.label}
          </li>
        ))}
      </ol>
    ),
    [stage, stageIdx]
  );

  return (
    <div className="sw-shell">
      <header className="sw-header">
        <div className="sw-brand">
          <span className="brand-icon"><BicorneIcon size={16} /></span> ARTREKHA configuration
        </div>
        <button className="btn btn-sm" onClick={() => void skip()} title="Close the wizard and configure the fleet by hand; reopen it later at #setup">Skip setup</button>
      </header>

      <div className="sw-body">
        <aside className="sw-rail">
          {stepper}
          <p className="sw-rail-note">
            Nothing is created until you press <b>Deploy: run all steps</b> on the Deploy page. Every step shows the exact commands first.
          </p>
        </aside>

        <main className="sw-main">
          {errors.length > 0 && (
            <div className="sw-errors" role="alert">
              <AlertTriangle size={14} />
              <ul>{errors.map((e) => <li key={e}>{e}</li>)}</ul>
            </div>
          )}

          {stage === "unlock" && (
            <section className="sw-card">
              <div className="sw-hero"><BicorneIcon size={220} /></div>
              <h2><KeyRound size={18} /> Enter the setup token</h2>
              <TokenHelp where={tokenWhere} />
              <Field label="Setup token">
                <input className="input mono" autoFocus value={tokenInput} onChange={(e) => setTokenInput(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void unlock()} />
              </Field>
              <div className="sw-actions">
                <button className="btn btn-primary" disabled={busy || tokenInput.trim().length < 10} onClick={() => void unlock()}>Unlock <ChevronRight size={14} /></button>
              </div>
            </section>
          )}

          {stage === "where" && answers && (
            <section className="sw-card">
              <h2>Where should the fleet run?</h2>
              <div className="sw-choice">
                <button className={`sw-option ${answers.target === "docker" ? "selected" : ""}`} onClick={() => set("target", "docker")}>
                  <Server size={20} />
                  <b>Docker host</b>
                  <span>A Linux machine with Docker. Run this console on that machine (reach it over an SSH tunnel).</span>
                </button>
                <button className={`sw-option ${answers.target === "kubernetes" ? "selected" : ""}`} onClick={() => set("target", "kubernetes")}>
                  <Boxes size={20} />
                  <b>Kubernetes</b>
                  <span>Any cluster you can reach with kubectl (1.29+). Images are pushed to your registry.</span>
                </button>
              </div>

              {answers.target === "docker" ? (
                <div className="sw-grid">
                <Field label="Docker context" hint="Must be a local engine (unix socket). 'default' is right for most hosts.">
                  <input className="input mono" value={answers.docker.context} onChange={(e) => set("docker", { ...answers.docker, context: e.target.value })} />
                </Field>
                <Field label="Cell subnet base" hint={(() => { const b = (answers.docker.cellSubnetBase || "10.78.0.0/24").replace(/\.0\.0\/24$/, ""); const [a, o] = b.split("."); const n = Number(o); return `Per-cell /24 subnets: ${a}.${n}.0.0/24 (db), ${a}.${n+1}.0.0/24 (svc), ${a}.${n+2}.0.0/24 (wan). Must not overlap Docker’s default pool.`; })()}>
                  <input className="input mono" value={answers.docker.cellSubnetBase} placeholder="10.78.0.0/24" onChange={(e) => set("docker", { ...answers.docker, cellSubnetBase: e.target.value })} />
                </Field>
                </div>
              ) : (
                <div className="sw-grid">
                  <Field label="Kubeconfig file" hint="Empty: KUBECONFIG or ~/.kube/config">
                    <input className="input mono" value={answers.kubernetes.kubeconfigPath} onChange={(e) => set("kubernetes", { ...answers.kubernetes, kubeconfigPath: e.target.value })} />
                  </Field>
                  <Field label="Context" hint="Empty: current context">
                    <input className="input mono" value={answers.kubernetes.context} onChange={(e) => set("kubernetes", { ...answers.kubernetes, context: e.target.value })} />
                  </Field>
                  <Field label="Service CIDR" hint="Your cluster's ClusterIP range. Fixed IPs for LiteLLM, Tyk and each cell database are taken from it.">
                    <input className="input mono" value={answers.kubernetes.serviceCidr} onChange={(e) => set("kubernetes", { ...answers.kubernetes, serviceCidr: e.target.value })} />
                  </Field>
                  <Field label="Storage class" hint="Empty: cluster default">
                    <input className="input mono" value={answers.kubernetes.storageClass} onChange={(e) => set("kubernetes", { ...answers.kubernetes, storageClass: e.target.value })} />
                  </Field>
                  <Field label="Image registry" hint="e.g. registry.example.com/artrekha (run docker login first)">
                    <input className="input mono" value={answers.kubernetes.imageRegistry} onChange={(e) => set("kubernetes", { ...answers.kubernetes, imageRegistry: e.target.value })} />
                  </Field>
                  <Field label="Image tag">
                    <input className="input mono" value={answers.kubernetes.imageTag} onChange={(e) => set("kubernetes", { ...answers.kubernetes, imageTag: e.target.value })} />
                  </Field>
                  <label className="sw-check">
                    <input type="checkbox" checked={answers.kubernetes.buildAndPush} onChange={(e) => set("kubernetes", { ...answers.kubernetes, buildAndPush: e.target.checked })} />
                    Build and push the images from this machine (needs Docker here)
                  </label>
                </div>
              )}

              <div className="sw-grid">
                <Field label="IaC tool">
                  <select className="input" value={answers.iac} onChange={(e) => set("iac", e.target.value as SetupAnswers["iac"])}>
                    <option value="terraform">Terraform</option>
                    <option value="tofu">OpenTofu</option>
                  </select>
                </Field>
                <Field label="ARTEX source folder" hint="Build context for the ARTEX image">
                  <input className="input mono" value={answers.artexSrc} onChange={(e) => set("artexSrc", e.target.value)} />
                </Field>
              </div>
              <div className="sw-actions">
                <button className="btn btn-primary" onClick={() => {
                  const errs: string[] = [];
                  if (answers.target === "docker") {
                    const csb = answers.docker.cellSubnetBase;
                    if (!csb || !/^\d{1,3}\.\d{1,3}\.0\.0\/24$/.test(csb)) errs.push("Cell subnet base must be CIDR notation, e.g. 10.78.0.0/24");
                  }
                  setErrors(errs);
                  if (errs.length === 0) setStage("models");
                }}>Next <ChevronRight size={14} /></button>
              </div>
            </section>
          )}

          {stage === "models" && answers && (
            <section className="sw-card">
              <h2>Models (LiteLLM)</h2>
              <div className="sw-choice">
                <button className={`sw-option ${answers.models.source === "bundled" ? "selected" : ""}`} onClick={() => set("models", { ...answers.models, source: "bundled" })}>
                  <Package size={20} />
                  <b>Bundled</b>
                  <span>Deploy LiteLLM with the shared services. Configure the upstream provider, key and models here.</span>
                </button>
                <button className={`sw-option ${answers.models.source === "external" ? "selected" : ""}`} onClick={() => set("models", { ...answers.models, source: "external" })}>
                  <ExternalLink size={20} />
                  <b>External</b>
                  <span>Point cells at a LiteLLM you already run. Model routes, keys and config live on that server.</span>
                </button>
              </div>
              <div className="sw-grid">
                {answers.models.source === "external" && (
                  <Field label="LiteLLM URL" hint="The base URL of your LiteLLM server, e.g. http://198.51.100.139:4000">
                    <input className="input mono" placeholder="http://198.51.100.139:4000" value={answers.models.externalUrl} onChange={(e) => set("models", { ...answers.models, externalUrl: e.target.value })} />
                  </Field>
                )}
                {answers.models.source === "bundled" && <Field label="Provider">
                  <select
                    className="input"
                    value={answers.models.provider}
                    onChange={(e) => {
                      const provider = e.target.value as LlmProvider;
                      setModelChoices([]);
                      setModelsNote("");
                      set("models", { ...answers.models, provider, baseUrl: PROVIDERS.find((p) => p.id === provider)?.base ?? "" });
                    }}
                  >
                    {PROVIDERS.map((p) => (
                      <option key={p.id} value={p.id}>{p.label}</option>
                    ))}
                  </select>
                </Field>}
                {answers.models.source === "bundled" && <>
                <Field label="Base URL" hint={answers.models.provider === "openai-compatible" ? "Required, e.g. http://10.0.0.5:8000/v1" : "Provider default; change it only for a gateway or region endpoint."}>
                  <input
                    className="input mono"
                    placeholder={PROVIDERS.find((p) => p.id === answers.models.provider)?.base || "http://10.0.0.5:8000/v1"}
                    value={answers.models.baseUrl}
                    onChange={(e) => set("models", { ...answers.models, baseUrl: e.target.value })}
                  />
                </Field>
                <Field
                  label="API key"
                  hint={
                    vaultManaged
                      ? `Loaded at runtime from Vault tmpfs volume (${view?.vaultSecretsVolume}).`
                      : view?.hasModelKey
                        ? "Saved. Leave empty to keep it."
                        : PROVIDERS.find((p) => p.id === answers.models.provider)?.keyHint
                  }
                >
                  <input
                    className="input mono"
                    type={vaultManaged ? "text" : "password"}
                    autoComplete="off"
                    disabled={vaultManaged}
                    value={vaultManaged ? VAULT_ENV_DISPLAY : modelKey}
                    onChange={(e) => setModelKey(e.target.value)}
                  />
                </Field>
                <Field label="Model (required)" hint={modelsNote || "Type the model id, or load the list from the provider."}>
                  <div className="sw-inline">
                    <input
                      className="input mono"
                      list="sw-model-choices"
                      placeholder={answers.models.provider === "anthropic" ? "claude-sonnet-5-5" : "model id"}
                      value={answers.models.model}
                      onChange={(e) => set("models", { ...answers.models, model: e.target.value })}
                    />
                    <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void loadModels()}>
                      <RotateCw size={12} /> Load models
                    </button>
                  </div>
                  <datalist id="sw-model-choices">
                    {modelChoices.map((m) => (
                      <option key={m} value={m} />
                    ))}
                  </datalist>
                </Field>
                <Field label="Planner model (optional)" hint="artex-planner; empty = same as the model above">
                  <input className="input mono" list="sw-model-choices" value={answers.models.plannerModel} onChange={(e) => set("models", { ...answers.models, plannerModel: e.target.value })} />
                </Field>
                <Field label="Fast model (optional)" hint="artex-fast; empty = same as the model above">
                  <input className="input mono" list="sw-model-choices" value={answers.models.fastModel} onChange={(e) => set("models", { ...answers.models, fastModel: e.target.value })} />
                </Field>
                </>}
                <Field label="Default ARTEX alias" hint="The LiteLLM alias new cells use">
                  <select className="input" value={answers.models.workerModel} onChange={(e) => set("models", { ...answers.models, workerModel: e.target.value as SetupAnswers["models"]["workerModel"] })}>
                    <option value="artex-worker">artex-worker (the model above)</option>
                    <option value="artex-planner">artex-planner (planner model)</option>
                    <option value="artex-fast">artex-fast (fast model)</option>
                    <option value="artex-private">artex-private (your private model, below)</option>
                  </select>
                </Field>
              </div>
              <h3 className="sw-subhead">Private model (optional)</h3>
              <p className="small">For engagements whose operation risk plan keeps target data in-house. Any OpenAI-compatible server (for example vLLM). It becomes the <code>artex-private</code> alias.</p>
              <div className="sw-grid">
                <Field label="Model" hint="openai/<served-model-name>">
                  <input className="input mono" value={answers.models.privateModel} onChange={(e) => set("models", { ...answers.models, privateModel: e.target.value })} />
                </Field>
                <Field label="Base URL" hint="e.g. http://10.0.0.5:8000/v1">
                  <input className="input mono" value={answers.models.privateBaseUrl} onChange={(e) => set("models", { ...answers.models, privateBaseUrl: e.target.value })} />
                </Field>
                <Field label="API key" hint={vaultManaged ? `Loaded at runtime from Vault tmpfs volume (${view?.vaultSecretsVolume}).` : view?.hasPrivateLlmKey ? "Saved. Leave empty to keep it." : "If the server needs one"}>
                  <input
                    className="input mono"
                    type={vaultManaged ? "text" : "password"}
                    autoComplete="off"
                    disabled={vaultManaged}
                    value={vaultManaged ? VAULT_ENV_DISPLAY : privateKey}
                    onChange={(e) => setPrivateKey(e.target.value)}
                  />
                </Field>
              </div>
              <h3 className="sw-subhead">Refusal fallback</h3>
              <p className="small">
                When the primary model returns a content-policy refusal, LiteLLM can automatically retry through
                the <code>artex-private</code> endpoint. This requires a private model configured above.
              </p>
              <div className="sw-grid">
                <Field label="Enable refusal fallback">
                  <select className="input" value={answers.fallback.enabled ? "yes" : "no"} onChange={(e) => set("fallback", { ...answers.fallback, enabled: e.target.value === "yes" })}>
                    <option value="no">No</option>
                    <option value="yes">Yes</option>
                  </select>
                </Field>
                {answers.fallback.enabled && (
                  <Field label="Max retries" hint="1-3">
                    <input className="input" type="number" min={1} max={3} value={answers.fallback.maxRetries} onChange={(e) => set("fallback", { ...answers.fallback, maxRetries: Math.min(3, Math.max(1, parseInt(e.target.value) || 2)) })} />
                  </Field>
                )}
              </div>
              <div className="sw-actions">
                <button className="btn" onClick={() => setStage("where")}>Back</button>
                <button className="btn btn-primary" onClick={() => setStage("osint")}>Next <ChevronRight size={14} /></button>
              </div>
            </section>
          )}

          {stage === "osint" && answers && (
            <section className="sw-card">
              <h2>OSINT (SpiderFoot)</h2>
              <div className="sw-choice">
                <button className={`sw-option ${answers.spiderfoot.mode === "bundled" ? "selected" : ""}`} onClick={() => set("spiderfoot", { ...answers.spiderfoot, mode: "bundled" })}>
                  <Package size={20} />
                  <b>Bundled</b>
                  <span>Run SpiderFoot with the shared services. OPSEC routing (proxy chains, Tor) is managed per cell.</span>
                </button>
                <button className={`sw-option ${answers.spiderfoot.mode === "external" ? "selected" : ""}`} onClick={() => set("spiderfoot", { ...answers.spiderfoot, mode: "external" })}>
                  <ExternalLink size={20} />
                  <b>External</b>
                  <span>Use a SpiderFoot server you already run. You manage its network routing independently.</span>
                </button>
              </div>
              {answers.spiderfoot.mode === "external" && (
                <div className="notice"><AlertTriangle size={14} /> Cell-level OPSEC routing options (proxy chains, Tor gateway) have no effect with an external SpiderFoot. You are responsible for configuring egress routing on that server.</div>
              )}
              <div className="sw-grid">
                {answers.spiderfoot.mode === "external" && (
                  <Field label="Server address" hint="IP or host, optional port (default 5001), e.g. 10.0.0.20 or 10.0.0.20:5001">
                    <input className="input mono" value={answers.spiderfoot.address} onChange={(e) => set("spiderfoot", { ...answers.spiderfoot, address: e.target.value })} />
                  </Field>
                )}
                <Field label="SpiderFoot admin user">
                  <input className="input mono" value={answers.spiderfoot.adminUser} onChange={(e) => set("spiderfoot", { ...answers.spiderfoot, adminUser: e.target.value })} />
                </Field>
                <Field
                  label="SpiderFoot admin password"
                  hint={view?.hasSpiderfootPassword ? "Saved. Leave empty to keep it." : answers.spiderfoot.mode === "external" ? "The existing server's password." : "12+ characters. You use it to review OSINT results in the SpiderFoot UI."}
                >
                  <input className="input mono" type="password" autoComplete="new-password" value={sfPassword} onChange={(e) => setSfPassword(e.target.value)} />
                </Field>
              </div>
              <div className="sw-actions">
                <button className="btn" onClick={() => setStage("models")}>Back</button>
                <button className="btn btn-primary" onClick={() => {
                  const errs: string[] = [];
                  const pw = sfPassword;
                  const mode = answers.spiderfoot.mode;
                  const sfMin = mode === "external" ? 1 : 12;
                  if (pw.length < sfMin || /[:\s$#'"`\\]/.test(pw)) {
                    errs.push(mode === "external"
                      ? "Enter the existing SpiderFoot server's password (no spaces or any of : $ # ' \" ` \\)"
                      : "SpiderFoot password must be at least 12 characters, without spaces or any of : $ # ' \" ` \\");
                  }
                  setErrors(errs);
                  if (errs.length === 0) setStage("proxy");
                }}>Next <ChevronRight size={14} /></button>
              </div>
            </section>
          )}

          {stage === "proxy" && answers && (
            <section className="sw-card">
              <h2>API proxy (Tyk)</h2>
              <p>Cells reach their MCP tools only through Tyk: a per-cell key with rate limit and quota, a JSON-RPC tool allowlist, and a header swap so the cell never holds the shim's token.</p>
              <div className="sw-choice">
                <button className={`sw-option ${answers.tyk.mode === "bundled" ? "selected" : ""}`} onClick={() => set("tyk", { ...answers.tyk, mode: "bundled" })}>
                  <Package size={20} />
                  <b>Bundled</b>
                  <span>Run Tyk and its Redis with the shared services, on an internal network only cells and their shims can reach.</span>
                </button>
                <button
                  className={`sw-option ${answers.tyk.mode === "external" ? "selected" : ""}`}
                  disabled={answers.target === "kubernetes"}
                  title={answers.target === "kubernetes" ? "Docker target only" : undefined}
                  onClick={() => set("tyk", { ...answers.tyk, mode: "external" })}
                >
                  <ExternalLink size={20} />
                  <b>External</b>
                  <span>Use a Tyk OSS gateway you already run. ARTREKHA pushes each cell's API definition and key through its control API.{answers.target === "kubernetes" ? " Docker target only." : ""}</span>
                </button>
              </div>
              {answers.tyk.mode === "external" && (
                <>
                  <div className="notice">
                    <AlertTriangle size={14} /> Each cell's MCP shim is published on this host at port {18900 + answers.cell.index} (18900 + cell number) so your Tyk can reach it.
                    It answers only requests carrying the cell's shim token, which Tyk adds. Limit that port to your Tyk's address on the host firewall.
                    The gateway must use file-based API definitions (use_db_app_configs off).
                  </div>
                  <div className="sw-grid">
                    <Field label="Gateway address (cells call this)" hint="IPv4 and port, e.g. 192.0.2.50:8080. An IP, because cells have no DNS; each cell's firewall admits only this address.">
                      <input className="input mono" value={answers.tyk.gatewayAddress} onChange={(e) => set("tyk", { ...answers.tyk, gatewayAddress: e.target.value })} />
                    </Field>
                    <Field label="Control API URL" hint="Where ARTREKHA registers API definitions and keys, e.g. http://192.0.2.50:9696">
                      <input className="input mono" value={answers.tyk.adminUrl} onChange={(e) => set("tyk", { ...answers.tyk, adminUrl: e.target.value })} />
                    </Field>
                    <Field label="This host's address, as Tyk reaches it" hint="IPv4 of this Docker host. Each cell's shim is published on it.">
                      <input className="input mono" value={answers.tyk.shimHost} onChange={(e) => set("tyk", { ...answers.tyk, shimHost: e.target.value })} />
                    </Field>
                    <Field label="Control API secret" hint={view?.hasTykAdminSecret ? "Saved. Leave empty to keep it." : "The gateway's 'secret' (x-tyk-authorization)."}>
                      <input className="input mono" type="password" autoComplete="new-password" value={tykSecret} onChange={(e) => setTykSecret(e.target.value)} />
                    </Field>
                  </div>
                </>
              )}
              <div className="sw-actions">
                <button className="btn" onClick={() => setStage("osint")}>Back</button>
                <button className="btn btn-primary" onClick={() => {
                  const errs = tykPageErrors(answers, tykSecret, Boolean(view?.hasTykAdminSecret));
                  setErrors(errs);
                  if (errs.length === 0) setStage("cell");
                }}>Next <ChevronRight size={14} /></button>
              </div>
            </section>
          )}

          {stage === "cell" && answers && (
            <section className="sw-card">
              <h2>First engagement (cell)</h2>
              <p>Each engagement runs in its own cell: one ARTEX, its own database, signing key, firewall and audit trail.</p>
              <div className="sw-grid">
                <Field label="Cell ID" hint="Lowercase, e.g. acme-2026q4">
                  <input className="input mono" value={answers.cell.cellId} onChange={(e) => set("cell", { ...answers.cell, cellId: e.target.value })} />
                </Field>
                <Field label="Cell number" hint="1-99. Picks the cell's subnets and ports; never reuse one.">
                  <input className="input mono" type="number" min={1} max={99} value={answers.cell.index} onChange={(e) => set("cell", { ...answers.cell, index: Number(e.target.value) })} />
                </Field>
                <Field label="Operator" hint="Runs the engagement: edits scope, reviews candidates">
                  <input className="input" value={answers.cell.operator} onChange={(e) => set("cell", { ...answers.cell, operator: e.target.value })} />
                </Field>
                <Field label="Approver" hint="A different person who signs each scope">
                  <input className="input" value={answers.cell.approver} onChange={(e) => set("cell", { ...answers.cell, approver: e.target.value })} />
                </Field>
                <Field label="LLM budget (USD per 30 days)">
                  <input className="input mono" type="number" min={1} value={answers.cell.llmBudgetUsd} onChange={(e) => set("cell", { ...answers.cell, llmBudgetUsd: Number(e.target.value) })} />
                </Field>
                <Field label="Engagement TTL (minutes)" hint="A signed scope expires into LOCKDOWN after this long">
                  <input className="input mono" type="number" min={15} value={answers.cell.ttlMinutes} onChange={(e) => set("cell", { ...answers.cell, ttlMinutes: Number(e.target.value) })} />
                </Field>
                <Field label="Declared egress IP (optional)" hint="The source IP in the rules of engagement. Docker sends all target traffic from it; it must be an address of the Docker host.">
                  <input className="input mono" value={answers.cell.egressIp} onChange={(e) => set("cell", { ...answers.cell, egressIp: e.target.value })} />
                </Field>
              </div>
              <div className="sw-actions">
                <button className="btn" onClick={() => setStage("proxy")}>Back</button>
                <button className="btn btn-primary" disabled={busy} onClick={() => void save("deploy")}>Save answers and review steps <ChevronRight size={14} /></button>
              </div>
            </section>
          )}

          {stage === "deploy" && (
            <section className="sw-deploy">
              <ol className="sw-steps">
                {steps.map((s) => (
                  <li key={s.id}>
                    <button className={`sw-step ${s.id === selected ? "selected" : ""}`} onClick={() => void loadPreview(s.id)}>
                      <StatusIcon status={s.status} />
                      <span>{s.title}</span>
                    </button>
                  </li>
                ))}
              </ol>

              <div className="sw-card sw-step-detail">
                {!answersSaved && <div className="notice">Save your answers first (First engagement page).</div>}
                {view?.releaseChanged && !autoRun && (
                  <div className="notice">
                    This release changes the deployment (compose files or IaC module), so the deploy runs again from Write configuration.
                    Steps that passed before do so again; nothing is lost.
                  </div>
                )}
                {answersSaved && steps.length > 0 && (
                  <div className="sw-actions sw-run-all">
                    {autoRun || view?.running ? (
                      <>
                        <span className="small"><Loader2 size={12} className="sw-spin" /> Deploying: step {Math.max(1, steps.findIndex((s) => s.id === (view?.running ?? selected)) + 1)} of {steps.length}. It moves on by itself and stops only if a step fails.</span>
                        <button className="btn btn-danger" onClick={() => void cancelDeploy()}><X size={14} /> Cancel deploy</button>
                      </>
                    ) : !allOk ? (
                      <button className="btn btn-primary" disabled={busy} onClick={() => void runAll()}>
                        <Play size={14} />{" "}
                        {steps.some((s) => s.status === "failed") ? "Retry and continue" : steps.some((s) => s.status === "ok") ? "Continue deploy" : "Deploy: run all steps"}
                      </button>
                    ) : null}
                  </div>
                )}
                {selectedStep && (
                  <>
                    <div className="sw-block-title">Step {selectedIndex + 1} of {steps.length}</div>
                    <h2>{selectedStep.title}</h2>
                    <p>{selectedStep.description}</p>
                    <div className="sw-expect"><b>Expect:</b> {selectedStep.expect}</div>
                  </>
                )}
                {preview && preview.id === selected && (
                  <>
                    {preview.commands.length > 0 && (
                      <div className="sw-block">
                        <div className="sw-block-title">Commands (run in order, no shell)</div>
                        {preview.commands.map((c, i) => (
                          <div key={i} className="sw-cmd">
                            <div className="sw-cmd-label">
                              {c.label}
                              {c.expectFailure && <span className="pill pill-amber pill-xs">must fail</span>}
                              {c.retry && <span className="pill pill-slate pill-xs">{c.retry}</span>}
                              {c.check && <span className="pill pill-emerald pill-xs">check: {c.check}</span>}
                            </div>
                            <pre>{c.argv.join(" ")}{c.stdin ? `\n< ${c.stdin}` : ""}</pre>
                          </div>
                        ))}
                      </div>
                    )}
                    {preview.files.map((f) => (
                      <div key={f.path} className="sw-block">
                        <div className="sw-block-title">Writes {f.path} (secrets masked)</div>
                        <pre className="sw-file">{f.content}</pre>
                      </div>
                    ))}
                    {preview.internal === "pin-key" && (
                      <div className="sw-block mono small">
                        Observed key fingerprint: {view?.observedPubkeySha256 || "(not read yet)"}
                      </div>
                    )}
                    <div className="sw-actions">
                      {preview.blockedBy ? (
                        (() => {
                          // Blocked by an earlier step (e.g. a plan spent by a failed apply): offer to go there.
                          const dep = /^'([^']+)' has not completed$/.exec(preview.blockedBy)?.[1];
                          const depStep = dep ? steps.find((x) => x.id === dep) : undefined;
                          return depStep ? (
                            <>
                              <button className="btn btn-primary" disabled={busy || Boolean(view?.running)} onClick={() => void loadPreview(depStep.id)}>
                                <RotateCw size={14} /> {depStep.status === "failed" ? "Re-run" : "Go to"}: {depStep.title}
                              </button>
                              <span className="muted small">{depStep.status === "failed" ? `'${depStep.title}' must pass again before this step can run.` : `Waiting: ${preview.blockedBy}`}</span>
                            </>
                          ) : <span className="muted small">Waiting: {preview.blockedBy}</span>;
                        })()
                      ) : (
                        <button className="btn" disabled={busy || Boolean(view?.running)} onClick={() => void runSelected()}>
                          {selectedStep?.status === "failed" || selectedStep?.status === "ok" ? <RotateCw size={14} /> : <Play size={14} />}
                          {selectedStep?.status === "ok" ? " Run again" : selectedStep?.status === "failed" ? " Retry" : " Run this step"}
                        </button>
                      )}
                      <span className="mono small muted" title="The server refuses to run anything other than what is shown here.">confirm {preview.previewHash.slice(0, 12)}</span>
                    </div>
                  </>
                )}
                {selectedStep && selectedStep.log && (
                  <div className="sw-block">
                    <div className="sw-block-title">Output {selectedStep.status === "running" && <Loader2 size={12} className="sw-spin" />} <CopyButton value={selectedStep.log} /></div>
                    <pre className="sw-log">{selectedStep.log}</pre>
                  </div>
                )}
                {selectedStep && nextStep && !autoRun && (
                  <div className="sw-actions">
                    <button
                      className={selectedOk ? "btn btn-primary" : "btn"}
                      disabled={!selectedOk || Boolean(view?.running)}
                      title={selectedOk ? undefined : "Lights up when this step has passed"}
                      onClick={proceed}
                    >
                      View next step: {nextStep.title} <ChevronRight size={14} />
                    </button>
                    {!selectedOk && <span className="muted small">Lights up when this step passes.</span>}
                  </div>
                )}
                {allOk && (
                  <div className="sw-actions">
                    <button className="btn btn-primary" onClick={() => setStage("done")}>All steps passed: hand off <ChevronRight size={14} /></button>
                  </div>
                )}
              </div>
            </section>
          )}

          {stage === "done" && view?.handoff && (
            <section className="sw-card">
              <h2><ShieldCheck size={18} className="text-emerald" /> Cell {view.handoff.cellId} is ready</h2>
              <p>
                The cell is running its signed LOCKDOWN policy: ARTEX can reach LiteLLM and Tyk, but no target yet.
                Give each person their own token. Copy them now: after you press Finish, they are only in the setup data folder.
              </p>
              <table className="data-table sw-handoff">
                <tbody>
                  <tr><th>Cell console</th><td className="mono">{view.handoff.consoleUrl}</td><td /></tr>
                  <tr><th>ARTEX UI</th><td className="mono">{view.handoff.artexUrl}</td><td /></tr>
                  <tr><th>Operator token ({view.handoff.operator.name})</th><td className="mono">{view.handoff.operator.token.slice(0, 6)}...</td><td><CopyButton value={view.handoff.operator.token} /></td></tr>
                  <tr><th>Approver token ({view.handoff.approver.name})</th><td className="mono">{view.handoff.approver.token.slice(0, 6)}...</td><td><CopyButton value={view.handoff.approver.token} /></td></tr>
                  <tr><th>Viewer token</th><td className="mono">{view.handoff.viewerToken.slice(0, 6)}...</td><td><CopyButton value={view.handoff.viewerToken} /></td></tr>
                  <tr><th>ARTEX login</th><td className="mono">{view.handoff.artexLogin.username} / {view.handoff.artexLogin.password.slice(0, 4)}...</td><td><CopyButton value={view.handoff.artexLogin.password} /></td></tr>
                </tbody>
              </table>
              <p className="small muted">Next: the operator enters the rules of engagement as scope (System &gt; Edit scope (YAML) in the cell console). Follow docs/fleet/ASSESSMENT-RUNBOOK.pdf from step 6.</p>
              <div className="sw-actions">
                <button className="btn" onClick={() => setStage("deploy")}>Back</button>
                <button className="btn btn-primary" disabled={busy} onClick={() => void finish()}>Finish and close setup</button>
              </div>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}
