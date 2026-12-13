import { createSignal, For, Show, onMount, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Line = { line: string; kind: string };

export default function App() {
  const [file, setFile] = createSignal("bloodhound.json");
  const [startPrincipal, setStartPrincipal] = createSignal("");
  const [target, setTarget] = createSignal("");
  const [fromType, setFromType] = createSignal("");
  const [toType, setToType] = createSignal("");
  const [algorithm, setAlgorithm] = createSignal("dijkstra");

  const [host, setHost] = createSignal("");
  const [port, setPort] = createSignal("389");
  const [ssl, setSsl] = createSignal(false);
  const [starttls, setStarttls] = createSignal(false);
  const [insecure, setInsecure] = createSignal(false);
  const [ntlm, setNtlm] = createSignal(false);
  const [hash, setHash] = createSignal("");
  const [kerberos, setKerberos] = createSignal(false);

  const [user, setUser] = createSignal("");
  const [pass, setPass] = createSignal("");
  const [sourceUser, setSourceUser] = createSignal("");
  const [sourcePass, setSourcePass] = createSignal("");
  const [baseDn, setBaseDn] = createSignal("");
  const [state, setState] = createSignal("aclforge_state.json");
  const [newPassword, setNewPassword] = createSignal("");
  const [execute, setExecute] = createSignal(false);
  const [dryRun, setDryRun] = createSignal(true);
  const [verbose, setVerbose] = createSignal(false);

  const [running, setRunning] = createSignal(false);
  const [status, setStatus] = createSignal("idle");
  const [lines, setLines] = createSignal<Line[]>([]);
  const [exportPath, setExportPath] = createSignal("");
  const [logFile, setLogFile] = createSignal("");

  let unlisten: (() => void) | undefined;
  onMount(async () => {
    const u1 = await listen<Line>("job-line", (e) => setLines((l) => [...l, e.payload]));
    const u2 = await listen<string>("job-status", (e) => setStatus(e.payload));
    const u3 = await listen<string>("job-finished", (e) => {
      setRunning(false);
      setStatus(e.payload ? "error: " + e.payload : "finished");
    });
    unlisten = () => { u1(); u2(); u3(); };
  });
  onCleanup(() => unlisten?.());

  async function start() {
    setLines([]);
    setExportPath("");
    setRunning(true);
    setStatus("starting...");
    try {
      await invoke("start_job", {
        cfg: {
          file: file(),
          start: startPrincipal(),
          target: target(),
          fromType: fromType(),
          toType: toType(),
          algorithm: algorithm(),
          host: host(),
          port: Number(port()) || 389,
          ssl: ssl(),
          starttls: starttls(),
          insecure: insecure(),
          ntlm: ntlm(),
          hash: hash(),
          kerberos: kerberos(),
          user: user(),
          pass: pass(),
          sourceUser: sourceUser(),
          sourcePassword: sourcePass(),
          baseDn: baseDn(),
          state: state(),
          newPassword: newPassword(),
          execute: execute(),
          dryRun: dryRun(),
          verbose: verbose(),
        },
      });
    } catch (e) {
      setRunning(false);
      setStatus("error: " + String(e));
    }
  }

  async function stop() {
    await invoke("stop_job");
    setStatus("stopping...");
  }

  async function exportLog() {
    const text = lines().map((l) => l.line).join("\n");
    const path = await invoke<string>("export_log", { text });
    setExportPath(path);
  }

  async function loadResults() {
    try {
      const text = await invoke<string>("read_state", { path: state() });
      setLogFile(text.slice(0, 4000));
    } catch (e) {
      setLogFile("cannot read state: " + String(e));
    }
  }

  return (
    <main>
      <header>
        <h1>AclForge</h1>
        <p class="sub">AD ACL path planner &amp; executor</p>
      </header>

      <section class="card">
        <label>BloodHound JSON
          <input value={file()} onInput={(e) => setFile(e.currentTarget.value)}
            autocapitalize="off" spellcheck={false} />
        </label>
        <div class="row">
          <label>From
            <input value={startPrincipal()} onInput={(e) => setStartPrincipal(e.currentTarget.value)}
              placeholder="alice@corp.local" autocapitalize="off" spellcheck={false} />
          </label>
          <label>To
            <input value={target()} onInput={(e) => setTarget(e.currentTarget.value)}
              placeholder="DOMAIN ADMINS@CORP.LOCAL" autocapitalize="off" spellcheck={false} />
          </label>
        </div>
        <div class="row">
          <label>From type
            <input value={fromType()} onInput={(e) => setFromType(e.currentTarget.value)}
              placeholder="User" autocapitalize="off" spellcheck={false} />
          </label>
          <label>To type
            <input value={toType()} onInput={(e) => setToType(e.currentTarget.value)}
              placeholder="Domain" autocapitalize="off" spellcheck={false} />
          </label>
          <label>Algorithm
            <select value={algorithm()} onChange={(e) => setAlgorithm(e.currentTarget.value)}>
              <option value="dijkstra">dijkstra</option>
              <option value="shortest">shortest</option>
              <option value="allsimple">allsimple</option>
            </select>
          </label>
        </div>
      </section>

      <section class="card">
        <h2>LDAP</h2>
        <div class="row">
          <label>Host
            <input value={host()} onInput={(e) => setHost(e.currentTarget.value)}
              placeholder="dc01.corp.local" autocapitalize="off" spellcheck={false} />
          </label>
          <label>Port
            <input type="number" min="1" max="65535" value={port()}
              onInput={(e) => setPort(e.currentTarget.value)} />
          </label>
        </div>
        <div class="row checks">
          <label><input type="checkbox" checked={ssl()} onChange={(e) => setSsl(e.currentTarget.checked)} /> tls</label>
          <label><input type="checkbox" checked={starttls()} onChange={(e) => setStarttls(e.currentTarget.checked)} /> starttls</label>
          <label><input type="checkbox" checked={insecure()} onChange={(e) => setInsecure(e.currentTarget.checked)} /> insecure</label>
        </div>
        <div class="row checks">
          <label><input type="checkbox" checked={ntlm()} onChange={(e) => setNtlm(e.currentTarget.checked)} /> ntlm</label>
          <label><input type="checkbox" checked={kerberos()} onChange={(e) => setKerberos(e.currentTarget.checked)} /> kerberos</label>
          <label><input type="checkbox" checked={verbose()} onChange={(e) => setVerbose(e.currentTarget.checked)} /> verbose</label>
        </div>
        <div class="row">
          <label>User
            <input value={user()} onInput={(e) => setUser(e.currentTarget.value)}
              autocapitalize="off" spellcheck={false} />
          </label>
          <label>Password
            <input type="password" value={pass()} onInput={(e) => setPass(e.currentTarget.value)} />
          </label>
        </div>
        <label>NT hash (pass-the-hash)
          <input value={hash()} onInput={(e) => setHash(e.currentTarget.value)}
            placeholder="32 hex chars" autocapitalize="off" spellcheck={false} />
        </label>
        <div class="row">
          <label>Source user
            <input value={sourceUser()} onInput={(e) => setSourceUser(e.currentTarget.value)}
              placeholder="alice" autocapitalize="off" spellcheck={false} />
          </label>
          <label>Source password
            <input type="password" value={sourcePass()} onInput={(e) => setSourcePass(e.currentTarget.value)} />
          </label>
        </div>
        <label>Base DN
          <input value={baseDn()} onInput={(e) => setBaseDn(e.currentTarget.value)}
            placeholder="DC=CORP,DC=LOCAL" autocapitalize="off" spellcheck={false} />
        </label>
      </section>

      <section class="card">
        <h2>Execution</h2>
        <div class="row">
          <label>State file
            <input value={state()} onInput={(e) => setState(e.currentTarget.value)}
              autocapitalize="off" spellcheck={false} />
          </label>
          <label>New password
            <input value={newPassword()} onInput={(e) => setNewPassword(e.currentTarget.value)}
              placeholder="ForceChangePassword" autocapitalize="off" spellcheck={false} />
          </label>
        </div>
        <div class="row checks">
          <label><input type="checkbox" checked={execute()} onChange={(e) => setExecute(e.currentTarget.checked)} /> execute</label>
          <label><input type="checkbox" checked={dryRun()} onChange={(e) => setDryRun(e.currentTarget.checked)} /> dry-run</label>
        </div>
        <div class="row">
          <button class="primary" disabled={running() || !startPrincipal() || !target()} onClick={start}>Run</button>
          <button disabled={!running()} onClick={stop}>Stop</button>
          <button disabled={!state()} onClick={loadResults}>State</button>
        </div>
        <p class="status">status: {status()}</p>
      </section>

      <section class="card">
        <div class="row between">
          <h2>Output ({lines().length})</h2>
          <button disabled={lines().length === 0} onClick={exportLog}>Export</button>
        </div>
        <Show when={exportPath()}><p class="path">{exportPath()}</p></Show>
        <Show when={lines().length > 0} fallback={<p class="empty">Nothing yet.</p>}>
          <pre class="log">
            <For each={lines()}>{(l) => <span class={l.kind === "err" ? "err" : ""}>{l.line}{"\n"}</span>}</For>
          </pre>
        </Show>
        <Show when={logFile()}><pre class="log state">{logFile()}</pre></Show>
      </section>

      <footer>Authorized testing only.</footer>
    </main>
  );
}
