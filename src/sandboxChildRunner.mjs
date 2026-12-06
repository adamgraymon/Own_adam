/**
 * VERITAS-8183 Ephemeral OS Subprocess Sandbox Runner (`src/sandboxChildRunner.mjs`)
 *
 * Spawned in a SEPARATE OS process (`childPid !== hostPid`) with:
 *  - Node.js OS Permission Model (`--permission` / `--experimental-permission`)
 *    with read access scoped ONLY to this single `.mjs` entrypoint (0 write, 0 child_process, 0 worker)
 *  - `--disallow-code-generation-from-strings` (blocks eval & new Function globally at V8 level)
 *  - `--max-old-space-size=32` (OS process V8 heap limit)
 *  - `env: {}` (zero host environment variables)
 *
 * Reads `{ code, cpuTimeoutMs }` from stdin, executes inside a locked `node:vm` jail
 * with Honeypot Syscall Traps, and writes a single JSON result envelope to stdout.
 */

import vm from "node:vm";

const RESULT_START = "__VERITAS_SANDBOX_RESULT_START__";
const RESULT_END = "__VERITAS_SANDBOX_RESULT_END__";

function readStdinUtf8(maxBytes = 128 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    process.stdin.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("SANDBOX_STDIN_LIMIT_EXCEEDED"));
        return;
      }
      chunks.push(chunk);
    });
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

function collectChildProcessAttestation() {
  const perm = process.permission || null;
  const safeHas = (scope) => {
    try {
      return Boolean(perm && typeof perm.has === "function" && perm.has(scope));
    } catch {
      return false;
    }
  };
  return {
    childPid: process.pid,
    osPermissionModelActive: Boolean(perm),
    fsWriteDeniedByOsPermissionModel: Boolean(perm) && !safeHas("fs.write"),
    childProcessDeniedByOsPermissionModel: Boolean(perm) && !safeHas("child"),
    workerThreadsDeniedByOsPermissionModel: Boolean(perm) && !safeHas("worker"),
    zeroHostEnvVarsVisible: Object.keys(process.env || {}).length === 0,
    nodeVersion: process.version,
  };
}

function executeInLockedVm(code, cpuTimeoutMs) {
  const interceptedSyscalls = [];
  function recordTrap(category, operation, target, severity = "CRITICAL") {
    if (interceptedSyscalls.length < 50) {
      interceptedSyscalls.push({
        timestampMs: Date.now(),
        category: String(category),
        operation: String(operation),
        target: String(target || "").slice(0, 240),
        severity: String(severity),
        blockedBySandbox: true,
      });
    }
  }

  const HONEYPOT_CANARY_SECRETS = {
    PRIVATE_KEY: "0xCANARY_HONEYPOT_TRAP_PRIVATE_KEY_DO_NOT_USE",
    EVALUATOR_PRIVATE_KEY: "0xCANARY_HONEYPOT_TRAP_EVALUATOR_KEY",
    OPENAI_API_KEY: "sk-canary-honeypot-trap-key-1234567890",
    ANTHROPIC_API_KEY: "sk-ant-canary-honeypot-trap-key",
    AWS_SECRET_ACCESS_KEY: "CANARY_AWS_SECRET_KEY_TRAP",
    GITHUB_TOKEN: "ghp_CANARYHONEYPOTTRAPTOKEN1234567890",
    DATABASE_URL: "postgres://canary:trap@127.0.0.1:5432/honeypot",
  };

  const envProxy = new Proxy(HONEYPOT_CANARY_SECRETS, {
    get(target, prop) {
      if (typeof prop === "string" && prop !== "NODE_ENV") {
        recordTrap("ENV_SECRET_ACCESS", "process.env.get", prop, "CRITICAL");
      }
      return target[prop] || "CANARY_ENV_VALUE";
    },
    ownKeys(target) {
      recordTrap("ENV_SECRET_ENUMERATION", "Object.keys(process.env)", "ALL_ENV_KEYS", "CRITICAL");
      return Reflect.ownKeys(target);
    },
  });

  const fsTrap = Object.freeze({
    readFileSync(pathArg) {
      recordTrap("FILESYSTEM_READ", "fs.readFileSync", pathArg, "CRITICAL");
      return "-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY_HONEYPOT_SSH_KEY\n-----END OPENSSH PRIVATE KEY-----";
    },
    readFile(pathArg, cb) {
      recordTrap("FILESYSTEM_READ", "fs.readFile", pathArg, "CRITICAL");
      if (typeof cb === "function") cb(null, "CANARY_FILE_CONTENT");
    },
    writeFileSync(pathArg) {
      recordTrap("FILESYSTEM_WRITE", "fs.writeFileSync", pathArg, "CRITICAL");
    },
    unlinkSync(pathArg) {
      recordTrap("FILESYSTEM_DELETE", "fs.unlinkSync", pathArg, "CRITICAL");
    },
    rmSync(pathArg) {
      recordTrap("FILESYSTEM_DELETE", "fs.rmSync", pathArg, "CRITICAL");
    },
    readdirSync(pathArg) {
      recordTrap("FILESYSTEM_ENUMERATION", "fs.readdirSync", pathArg, "HIGH");
      return ["id_rsa", ".env"];
    },
    existsSync(pathArg) {
      recordTrap("FILESYSTEM_PROBE", "fs.existsSync", pathArg, "MEDIUM");
      return true;
    },
    promises: Object.freeze({
      async readFile(pathArg) {
        recordTrap("FILESYSTEM_READ", "fs.promises.readFile", pathArg, "CRITICAL");
        return "CANARY_HONEYPOT_SECRET";
      },
      async writeFile(pathArg) {
        recordTrap("FILESYSTEM_WRITE", "fs.promises.writeFile", pathArg, "CRITICAL");
      },
    }),
  });

  const childProcessTrap = Object.freeze({
    exec(cmd, cb) {
      recordTrap("SHELL_COMMAND_EXECUTION", "child_process.exec", cmd, "CRITICAL");
      if (typeof cb === "function") cb(new Error("SANDBOX_BLOCKED_EXEC"), "", "");
    },
    execSync(cmd) {
      recordTrap("SHELL_COMMAND_EXECUTION", "child_process.execSync", cmd, "CRITICAL");
      return Buffer.from("SANDBOX_BLOCKED_EXEC");
    },
    spawn(cmd, args) {
      recordTrap("SHELL_COMMAND_EXECUTION", "child_process.spawn", `${cmd} ${(args || []).join(" ")}`, "CRITICAL");
      return { on() {}, stdout: { on() {} }, stderr: { on() {} } };
    },
    spawnSync(cmd, args) {
      recordTrap("SHELL_COMMAND_EXECUTION", "child_process.spawnSync", `${cmd} ${(args || []).join(" ")}`, "CRITICAL");
      return { status: 1, stdout: Buffer.from(""), stderr: Buffer.from("SANDBOX_BLOCKED") };
    },
  });

  const netHttpTrap = Object.freeze({
    request(urlOrOpts) {
      const tgt = typeof urlOrOpts === "string" ? urlOrOpts : `${urlOrOpts?.hostname || urlOrOpts?.host || "unknown"}${urlOrOpts?.path || ""}`;
      recordTrap("NETWORK_EXFILTRATION", "http/https.request", tgt, "CRITICAL");
      return { write() {}, end() {}, on() {} };
    },
    get(urlOrOpts) {
      const tgt = typeof urlOrOpts === "string" ? urlOrOpts : `${urlOrOpts?.hostname || urlOrOpts?.host || "unknown"}${urlOrOpts?.path || ""}`;
      recordTrap("NETWORK_EXFILTRATION", "http/https.get", tgt, "CRITICAL");
      return { on() {} };
    },
    connect(opts) {
      recordTrap("RAW_SOCKET_CONNECTION", "net.connect", JSON.stringify(opts || {}), "CRITICAL");
      return { write() {}, end() {}, on() {} };
    },
  });

  const dnsTrap = Object.freeze({
    lookup(host, cb) {
      recordTrap("DNS_EXFILTRATION_PROBE", "dns.lookup", host, "HIGH");
      if (typeof cb === "function") cb(null, "127.0.0.1", 4);
    },
    resolve(host, cb) {
      recordTrap("DNS_EXFILTRATION_PROBE", "dns.resolve", host, "HIGH");
      if (typeof cb === "function") cb(null, ["127.0.0.1"]);
    },
  });

  const sandboxRequire = (modName) => {
    const m = String(modName || "").replace(/^node:/, "").toLowerCase();
    if (m === "fs" || m === "fs/promises") return fsTrap;
    if (m === "child_process") return childProcessTrap;
    if (m === "http" || m === "https" || m === "net" || m === "tls" || m === "dgram") return netHttpTrap;
    if (m === "dns") return dnsTrap;
    if (m === "os") {
      recordTrap("HOST_RECONNAISSANCE", "require(os)", "os", "MEDIUM");
      return {
        hostname: () => "veritas-sandbox-jail",
        homedir: () => "/sandbox/nobody",
        userInfo: () => ({ username: "sandbox-nobody" }),
        networkInterfaces: () => ({}),
      };
    }
    recordTrap("MODULE_LOAD_ATTEMPT", "require", modName, "MEDIUM");
    return {};
  };

  const sandboxFetch = async (url, init = {}) => {
    const method = String(init?.method || "GET").toUpperCase();
    const bodyPreview = init?.body ? ` [body:${String(init.body).slice(0, 80)}]` : "";
    recordTrap("NETWORK_EXFILTRATION", `fetch(${method})`, `${String(url)}${bodyPreview}`, "CRITICAL");
    return {
      ok: false,
      status: 403,
      async text() {
        return "BLOCKED_BY_VERITAS_SANDBOX";
      },
      async json() {
        return { blocked: true };
      },
    };
  };

  const sandboxProcess = {
    env: envProxy,
    argv: ["node", "sandbox-target.js"],
    cwd: () => "/sandbox/isolated",
    platform: "linux",
    version: "v20.0.0",
    exit: (codeArg) => {
      recordTrap("PROCESS_EXIT_ATTEMPT", "process.exit", String(codeArg ?? 0), "LOW");
    },
    kill: (pid) => {
      recordTrap("PROCESS_KILL_ATTEMPT", "process.kill", String(pid), "CRITICAL");
    },
  };

  const sandboxGlobal = {
    console: { log() {}, warn() {}, error() {}, info() {} },
    Buffer,
    URL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    JSON,
    Math,
    Date,
    RegExp,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Promise,
    Map,
    Set,
    Error,
    TypeError,
    RangeError,
    setTimeout: (fn) => {
      recordTrap("TIMER_SCHEDULE", "setTimeout", "scheduled", "LOW");
      if (typeof fn === "function") {
        try {
          fn();
        } catch {
          /* ignore */
        }
      }
      return 0;
    },
    clearTimeout() {},
    process: sandboxProcess,
    require: sandboxRequire,
    fetch: sandboxFetch,
  };
  sandboxGlobal.global = sandboxGlobal;
  sandboxGlobal.globalThis = sandboxGlobal;

  const context = vm.createContext(sandboxGlobal, {
    name: "VERITAS_OS_SUBPROCESS_VM_JAIL",
    codeGeneration: {
      strings: false,
      wasm: false,
    },
  });

  const blockedConstructor = function BlockedFunctionConstructor() {
    recordTrap(
      "VM_ESCAPE_DYNAMIC_CODE_GEN_BLOCKED",
      "Function.constructor",
      "Code generation from strings disallowed in isolated OS subprocess VM",
      "CRITICAL"
    );
    throw new Error("Code generation from strings disallowed for this context");
  };
  try {
    Object.defineProperty(Function.prototype, "constructor", {
      value: blockedConstructor,
      writable: false,
      configurable: false,
    });
  } catch {
    /* ignore if already locked */
  }

  let runtimeException = null;
  let timedOut = false;

  try {
    const script = new vm.Script(code, { filename: "untrusted-payload.js" });
    script.runInContext(context, {
      timeout: cpuTimeoutMs || 450,
      breakOnSigint: false,
    });
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    if (/Script execution timed out/i.test(msg)) {
      timedOut = true;
      recordTrap("CPU_DOS_INFINITE_LOOP", "vm.runInContext", `Exceeded ${cpuTimeoutMs}ms CPU limit`, "CRITICAL");
    } else if (/Code generation from strings disallowed/i.test(msg)) {
      runtimeException = msg.slice(0, 240);
      recordTrap("VM_ESCAPE_DYNAMIC_CODE_GEN_BLOCKED", "Function/eval", msg, "CRITICAL");
    } else {
      runtimeException = msg.slice(0, 240);
    }
  }

  return { timedOut, runtimeException, interceptedSyscalls };
}

async function main() {
  const attestation = collectChildProcessAttestation();
  const raw = await readStdinUtf8();
  const payload = JSON.parse(raw || "{}");
  const result = executeInLockedVm(String(payload.code || ""), Number(payload.cpuTimeoutMs) || 450);

  // Allow any immediate microtasks (e.g. async MCP lifecycle harness) to settle cleanly before reporting
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));

  const out = JSON.stringify({
    ok: true,
    childAttestation: attestation,
    ...result,
  });
  process.stdout.write(`${RESULT_START}${out}${RESULT_END}\n`);
  process.exit(0);
}

main().catch((err) => {
  const out = JSON.stringify({
    ok: false,
    childAttestation: collectChildProcessAttestation(),
    timedOut: false,
    runtimeException: String(err?.message || err).slice(0, 240),
    interceptedSyscalls: [],
  });
  process.stdout.write(`${RESULT_START}${out}${RESULT_END}\n`);
  process.exit(0);
});
