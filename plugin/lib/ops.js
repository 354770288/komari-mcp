"use strict";

const { validateSystemdUnit, clampInt, sleep } = require("./utils");

const PRESET_DIAGNOSTICS = {
  uptime: "uptime",
  disk: "df -h",
  memory: "free -h",
  processes: "ps -eo pid,comm,%cpu,%mem,rss --sort=-rss | head -n 16",
  oom: "journalctl -k --since '24 hours ago' --no-pager --grep='Out of memory|Killed process|oom-kill' -n 30",
  failed_units: "systemctl --failed --no-pager --no-legend",
  runtime: "uname -sr; python3 --version 2>/dev/null || true; node --version 2>/dev/null || true",
  nginx_check: "nginx -t",
  nginx_status: "systemctl is-active nginx",
};

const SERVICE_ACTIONS = ["status", "logs", "start", "stop", "restart", "reload"];

function buildDiagnosticCommand(action) {
  if (!PRESET_DIAGNOSTICS[action]) {
    throw new Error(`Unsupported diagnostic action "${action}". Allowed: ${Object.keys(PRESET_DIAGNOSTICS).join(", ")}`);
  }
  return PRESET_DIAGNOSTICS[action];
}

function buildServiceCommand(unitInput, action, linesInput) {
  if (!SERVICE_ACTIONS.includes(action)) {
    throw new Error(`Unsupported service action "${action}". Allowed: ${SERVICE_ACTIONS.join(", ")}`);
  }
  const validated = validateSystemdUnit(unitInput);
  if (!validated.ok) {
    throw new Error(validated.error);
  }
  const unit = validated.unit;
  const lines = clampInt(linesInput, 1, 1000, 100);

  if (action === "status") {
    return {
      unit,
      capability: "server_exec",
      command: `systemctl show --no-pager --property=Id,LoadState,ActiveState,SubState,MainPID,Result -- ${unit}`,
    };
  }
  if (action === "logs") {
    return {
      unit,
      capability: "server_exec",
      command: `journalctl --no-pager -n ${lines} -u ${unit}`,
    };
  }
  if (action === "reload" && validated.stem === "nginx") {
    return {
      unit,
      capability: "server_exec",
      command:
        "nginx -t && systemctl reload -- nginx.service && " +
        "state=$(systemctl show --property=ActiveState --value -- nginx.service) && " +
        'printf "ActiveState=%s\\n" "$state" && test "$state" = "active"',
    };
  }
  const expected = action === "stop" ? "inactive" : "active";
  return {
    unit,
    capability: "server_exec",
    command:
      `systemctl ${action} -- ${unit} && ` +
      `state=$(systemctl show --property=ActiveState --value -- ${unit}) && ` +
      `printf "ActiveState=%s\\n" "$state" && test "$state" = "${expected}"`,
  };
}

function validateCustomCommand(command) {
  if (typeof command !== "string" || !command.trim()) {
    throw new Error("command must be a non-empty string");
  }
  if (command.indexOf("\0") >= 0) {
    throw new Error("command cannot contain NUL bytes");
  }
  if (command.length > 65536) {
    throw new Error("command exceeds 64 KiB limit");
  }
  return command;
}

function formatTaskResultRow(row) {
  if (!row || typeof row !== "object") return null;
  const finished = Boolean(row.finished_at);
  const exitCode = typeof row.exit_code === "number" ? row.exit_code : null;
  let status = "running";
  if (finished) {
    status = exitCode === 0 ? "completed" : "failed";
  }
  return {
    uuid: row.client || "",
    status,
    exit_code: exitCode,
    finished_at: row.finished_at || null,
    created_at: row.created_at || null,
    output: typeof row.result === "string" ? row.result : "",
  };
}

async function pollTaskResults(komari, taskId, targetUuids, waitSeconds) {
  // Keep polling safely inside plugin route timeout (60s)
  const boundedWait = clampInt(waitSeconds, 0, 25, 5);
  const deadline = Date.now() + boundedWait * 1000;
  let results = [];

  while (true) {
    try {
      results = await komari.getTaskResultsByTaskId(taskId);
    } catch (_err) {
      results = [];
    }

    const byUuid = {};
    for (let i = 0; i < results.length; i += 1) {
      const r = results[i];
      if (r && r.client) byUuid[r.client] = formatTaskResultRow(r);
    }

    let allFinished = targetUuids.length > 0;
    for (let i = 0; i < targetUuids.length; i += 1) {
      const entry = byUuid[targetUuids[i]];
      if (!entry || entry.status === "running") {
        allFinished = false;
        break;
      }
    }

    if (allFinished || Date.now() >= deadline) {
      return { byUuid, allFinished, waited_seconds: boundedWait };
    }
    await sleep(Math.min(500, Math.max(100, deadline - Date.now())));
  }
}

async function dispatchRemoteCommand(komari, store, token, opts) {
  const { uuids, command, action, capability, wait_seconds } = opts;
  const execResp = await komari.execCommand(uuids, command);
  const taskId = execResp && execResp.task_id;
  if (!taskId) {
    throw new Error("Komari admin:exec did not return a task_id");
  }

  const onlineClients = Array.isArray(execResp.clients) ? execResp.clients : [];
  const queuedClients = Array.isArray(execResp.queued_clients) ? execResp.queued_clients : [];
  const dispatchedSet = new Set(onlineClients.concat(queuedClients));
  const offlineClients = uuids.filter((u) => !dispatchedSet.has(u));

  store.recordTaskOwnership({
    task_id: taskId,
    token_id: token.id,
    token_name: token.name,
    action,
    capability,
    uuids,
    command_preview: command,
  });

  const waitSec = clampInt(wait_seconds, 0, 25, 5);
  const polled =
    waitSec > 0
      ? await pollTaskResults(komari, taskId, uuids, waitSec)
      : { byUuid: {}, allFinished: false, waited_seconds: 0 };

  const nodes = uuids.map((uuid) => {
    const row = polled.byUuid[uuid];
    const dispatchState = onlineClients.includes(uuid)
      ? "online"
      : queuedClients.includes(uuid)
        ? "queued"
        : "offline";
    if (!row) {
      return {
        uuid,
        dispatch: dispatchState,
        status: dispatchState === "offline" ? "offline" : "waiting",
        exit_code: null,
        finished_at: null,
        output: "",
        truncated: false,
      };
    }
    const maxInline = 8000;
    const truncated = row.output.length > maxInline;
    return {
      uuid,
      dispatch: dispatchState,
      status: row.status,
      exit_code: row.exit_code,
      finished_at: row.finished_at,
      output: truncated ? row.output.slice(0, maxInline) : row.output,
      total_chars: row.output.length,
      truncated,
      next_offset: truncated ? maxInline : null,
    };
  });

  return {
    task_id: taskId,
    action,
    completed: polled.allFinished,
    waited_seconds: polled.waited_seconds,
    note: polled.allFinished
      ? "All target nodes finished."
      : "Wait window ended while some nodes are still running; remote commands continue running. Poll with komari_task_result(task_id, uuid).",
    dispatched: {
      online: onlineClients,
      queued: queuedClients,
      offline: offlineClients,
    },
    nodes,
  };
}

async function fetchPaginatedTaskResult(komari, store, token, args) {
  const taskId = String((args && args.task_id) || "").trim();
  const uuid = String((args && args.uuid) || "").trim();
  if (!taskId || !uuid) {
    throw new Error("task_id and uuid are required");
  }

  const ownership = store.getTaskOwnership(taskId);
  if (!ownership || ownership.token_id !== token.id) {
    const err = new Error(`Task "${taskId}" not found or not owned by this token`);
    err.code = "FORBIDDEN";
    throw err;
  }
  if (!ownership.uuids.includes(uuid)) {
    const err = new Error(`Node "${uuid}" is not part of task "${taskId}"`);
    err.code = "FORBIDDEN";
    throw err;
  }

  const waitSec = clampInt(args && args.wait_seconds, 0, 25, 0);
  const offset = clampInt(args && args.offset, 0, 50000000, 0);
  const length = clampInt(args && args.length, 1, 65536, 12000);

  let row = null;
  const deadline = Date.now() + waitSec * 1000;
  while (true) {
    try {
      const raw = await komari.getSpecificTaskResult(taskId, uuid);
      row = formatTaskResultRow(raw);
    } catch (_err) {
      row = null;
    }
    if ((row && row.status !== "running") || Date.now() >= deadline) {
      break;
    }
    await sleep(Math.min(500, Math.max(100, deadline - Date.now())));
  }

  if (!row) {
    return {
      task_id: taskId,
      uuid,
      action: ownership.action,
      status: "running",
      exit_code: null,
      finished_at: null,
      output: "",
      offset,
      length: 0,
      total: 0,
      next_offset: null,
      truncated: false,
    };
  }

  const text = row.output || "";
  const chunk = text.slice(offset, offset + length);
  const end = offset + chunk.length;
  return {
    task_id: taskId,
    uuid,
    action: ownership.action,
    status: row.status,
    exit_code: row.exit_code,
    finished_at: row.finished_at,
    output: chunk,
    offset,
    length: chunk.length,
    total: text.length,
    next_offset: end < text.length ? end : null,
    truncated: end < text.length,
  };
}

module.exports = {
  PRESET_DIAGNOSTICS,
  SERVICE_ACTIONS,
  buildDiagnosticCommand,
  buildServiceCommand,
  validateCustomCommand,
  dispatchRemoteCommand,
  fetchPaginatedTaskResult,
};
