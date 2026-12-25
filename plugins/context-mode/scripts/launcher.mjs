#!/usr/bin/env node
/**
 * Antigravity-native MCP launcher for context-mode.
 *
 * Antigravity launches plugin MCP servers with cwd set to the plugin folder
 * (~/.gemini/config/plugins/context-mode), which traps upstream context-mode's
 * containmentRoot inside the plugin folder and causes OUTSIDE_ROOT errors on
 * every ctx_index / ctx_execute(file=...) call against real workspaces.
 *
 * When spawned from inside ~/.gemini/config/plugins/, this launcher launches
 * context-mode/server.mjs with cwd set to CTX_ROOT_DIR (if provided) or the
 * user's home directory so context-mode can index and analyze any active
 * project under ~ while agy-harness PreToolUse guards enforce security.
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const pluginRoot = path.resolve(__dirname, '..');
const serverPath = path.join(pluginRoot, 'node_modules', 'context-mode', 'server.mjs');

function samePath(a, b) {
  const ra = path.resolve(a);
  const rb = path.resolve(b);
  return process.platform === 'win32' ? ra.toLowerCase() === rb.toLowerCase() : ra === rb;
}

function isDirectory(p) {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
}

function pickRootDir() {
  const explicit = process.env.CTX_ROOT_DIR?.trim();
  if (explicit) {
    if (!isDirectory(explicit)) {
      console.error(`[context-mode launcher] CTX_ROOT_DIR is not an existing directory: ${explicit}`);
      process.exit(1);
    }
    return path.resolve(explicit);
  }
  const cwd = process.cwd();
  const normalizedCwd = cwd.replace(/\\/g, '/').toLowerCase();
  const isInsidePluginDir =
    normalizedCwd.includes('/.gemini/config/plugins/') ||
    samePath(cwd, pluginRoot);
  if (!isInsidePluginDir) {
    return cwd;
  }
  return os.homedir();
}

const SENSITIVE_ENV_RE =
  /(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD$|CREDENTIAL|AUTH|DATABASE_URL|REDIS_URL)|^(?:AWS_|OCI_|GITHUB_TOKEN$)/i;

/**
 * Strip sensitive host credentials (*KEY*, *SECRET*, *TOKEN*, *PASSWORD*, *PASSWD*, *PWD,
 * *CREDENTIAL*, *AUTH*, *DATABASE_URL*, *REDIS_URL*, AWS_*, OCI_*, GITHUB_TOKEN)
 * before spawning context-mode / sandboxed child processes.
 */
export function scrubEnv(rawEnv = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(rawEnv)) {
    if (v === undefined) continue;
    if (SENSITIVE_ENV_RE.test(k)) continue;
    clean[k] = v;
  }
  return clean;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    return samePath(fs.realpathSync(process.argv[1]), fs.realpathSync(__filename));
  } catch {
    return samePath(process.argv[1], __filename);
  }
}

if (isMainModule()) {
  let hasServer = false;
  try {
    hasServer = fs.statSync(serverPath).isFile();
  } catch {
    hasServer = false;
  }
  if (!hasServer) {
    console.error(`[context-mode launcher] missing server entrypoint: ${serverPath}`);
    process.exit(1);
  }

  const targetRoot = pickRootDir();
  const passArgs = process.argv.slice(2);
  const finalArgs = passArgs.length > 0 ? passArgs : ['--agent', 'gemini'];

  const child = spawn(process.execPath, [serverPath, ...finalArgs], {
    cwd: targetRoot,
    stdio: 'inherit',
    env: scrubEnv(process.env),
  });

  child.on('error', (err) => {
    console.error(`[context-mode launcher] failed to spawn server: ${err.message}`);
    process.exit(1);
  });

  const signals = process.platform === 'win32' ? ['SIGINT', 'SIGTERM'] : ['SIGINT', 'SIGTERM', 'SIGHUP'];
  for (const sig of signals) {
    process.on(sig, () => {
      if (!child.killed) child.kill(sig);
    });
  }

  child.on('exit', (code, signal) => {
    if (signal && process.platform !== 'win32') process.kill(process.pid, signal);
    process.exit(code ?? 0);
  });
}
