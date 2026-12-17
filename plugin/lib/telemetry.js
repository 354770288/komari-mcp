"use strict";

const { clampInt } = require("./utils");
const { filterMonitorVisibleNodes } = require("./policy");

const STATE_PRIORITY = ["offline", "alert", "stale", "unknown", "healthy"];

function finiteNumber(val) {
  return typeof val === "number" && Number.isFinite(val) ? val : null;
}

function pct(used, total) {
  const u = finiteNumber(used);
  const t = finiteNumber(total);
  if (u === null || t === null || t <= 0 || u < 0) return null;
  return Math.round((u / t) * 10000) / 100;
}

function round2(val) {
  return val === null || val === undefined || !Number.isFinite(val) ? null : Math.round(val * 100) / 100;
}

function computeStatusMetrics(node, status) {
  const s = status && typeof status === "object" ? status : {};
  const n = node && typeof node === "object" ? node : {};
  const cpu = finiteNumber(s.cpu);
  const ramUsed = finiteNumber(s.ram);
  const ramTotal = finiteNumber(s.ram_total) > 0 ? finiteNumber(s.ram_total) : finiteNumber(n.mem_total);
  const swapUsed = finiteNumber(s.swap);
  const swapTotal = finiteNumber(s.swap_total) > 0 ? finiteNumber(s.swap_total) : finiteNumber(n.swap_total);
  const diskUsed = finiteNumber(s.disk);
  const diskTotal = finiteNumber(s.disk_total) > 0 ? finiteNumber(s.disk_total) : finiteNumber(n.disk_total);

  return {
    cpu_percent: cpu !== null && cpu >= 0 && cpu <= 100 ? round2(cpu) : null,
    ram_used: ramUsed,
    ram_total: ramTotal,
    ram_percent: pct(ramUsed, ramTotal),
    swap_used: swapUsed,
    swap_total: swapTotal,
    swap_percent: pct(swapUsed, swapTotal),
    disk_used: diskUsed,
    disk_total: diskTotal,
    disk_percent: pct(diskUsed, diskTotal),
    load1: finiteNumber(s.load),
    load5: finiteNumber(s.load5),
    load15: finiteNumber(s.load15),
    net_in_bps: finiteNumber(s.net_in),
    net_out_bps: finiteNumber(s.net_out),
    net_total_down: finiteNumber(s.net_total_down),
    net_total_up: finiteNumber(s.net_total_up),
    process: finiteNumber(s.process),
    connections: finiteNumber(s.connections),
    connections_udp: finiteNumber(s.connections_udp),
    uptime: finiteNumber(s.uptime),
    gpu_percent: finiteNumber(s.gpu),
    gpu_count: finiteNumber(s.gpu_count),
    ping: s.ping && typeof s.ping === "object" ? s.ping : {},
  };
}

function assessNodeState(online, reportTime, metrics, threshold, staleSeconds, nowMs) {
  if (online === false) {
    return { state: "offline", reasons: ["Node reported offline"] };
  }
  if (online !== true) {
    return { state: "unknown", reasons: ["Online state unavailable"] };
  }
  const ts = reportTime ? Date.parse(reportTime) : NaN;
  if (!Number.isFinite(ts)) {
    return { state: "unknown", reasons: ["Missing or invalid report timestamp"] };
  }
  const ageSeconds = (nowMs - ts) / 1000;
  if (ageSeconds < -60) {
    return { state: "unknown", reasons: ["Report timestamp is more than 60s in the future"] };
  }
  if (ageSeconds > staleSeconds) {
    return { state: "stale", reasons: [`Last report was ${Math.round(ageSeconds)}s ago (> ${staleSeconds}s)`] };
  }

  const reasons = [];
  const missing = [];
  const checks = [
    ["cpu_percent", "CPU"],
    ["ram_percent", "RAM"],
    ["disk_percent", "Disk"],
  ];
  let alerting = false;
  for (let i = 0; i < checks.length; i += 1) {
    const [field, label] = checks[i];
    const v = metrics[field];
    if (v === null) {
      missing.push(label);
    } else if (v >= threshold) {
      alerting = true;
      reasons.push(`${label}=${v}% >= ${threshold}%`);
    }
  }
  if (missing.length > 0) {
    reasons.push(`Missing metrics: ${missing.join(", ")}`);
  }
  if (alerting) return { state: "alert", reasons };
  if (missing.length > 0) return { state: "unknown", reasons };
  return { state: "healthy", reasons: [] };
}

async function getFleetStatus(komari, token, args) {
  const allNodes = await komari.getAllNodes();
  const visibleNodes = filterMonitorVisibleNodes(token, allNodes);
  const visibleUuids = Object.keys(visibleNodes);
  const stats = visibleUuids.length > 0 ? await komari.getNodesLatestStatus(visibleUuids) : {};

  const query = String((args && args.query) || "").trim().toLowerCase();
  const groupFilter = String((args && args.group) || "").trim().toLowerCase();
  const stateFilter = String((args && args.state) || "all").trim().toLowerCase();
  const sortBy = String((args && args.sort) || "severity").trim().toLowerCase();
  const thresholdRaw = args && args.threshold !== undefined ? Number(args.threshold) : 90;
  const threshold = Number.isFinite(thresholdRaw) && thresholdRaw > 0 && thresholdRaw <= 100 ? thresholdRaw : 90;
  const staleSeconds = clampInt(args && args.stale_seconds, 1, 86400, 180);
  const limit = clampInt(args && args.limit, 1, 200, 50);
  const offset = clampInt(args && args.offset, 0, 100000, 0);

  if (!["all", "issues", ...STATE_PRIORITY].includes(stateFilter)) {
    throw new Error(`Invalid state filter "${stateFilter}"`);
  }
  const sortFieldMap = {
    severity: "severity",
    name: "name",
    cpu: "cpu_percent",
    cpu_percent: "cpu_percent",
    ram: "ram_percent",
    ram_percent: "ram_percent",
    disk: "disk_percent",
    disk_percent: "disk_percent",
  };
  const resolvedSort = sortFieldMap[sortBy];
  if (!resolvedSort) {
    throw new Error(`Invalid sort option "${sortBy}"`);
  }

  const nowMs = Date.now();
  const rows = [];
  for (let i = 0; i < visibleUuids.length; i += 1) {
    const uuid = visibleUuids[i];
    const node = visibleNodes[uuid];
    const st = stats[uuid] || {};
    const online = typeof st.online === "boolean" ? st.online : null;
    const m = computeStatusMetrics(node, st);
    const assessment = assessNodeState(online, st.time, m, threshold, staleSeconds, nowMs);
    rows.push({
      uuid,
      name: node.name || uuid,
      group: node.group || "",
      region: node.region || "",
      os: node.os || "",
      ipv4: node.ipv4 || "",
      can_operate: Boolean(node.can_operate),
      online,
      time: st.time || null,
      cpu_percent: m.cpu_percent,
      ram_percent: m.ram_percent,
      disk_percent: m.disk_percent,
      load1: m.load1,
      net_in_bps: m.net_in_bps,
      net_out_bps: m.net_out_bps,
      state: assessment.state,
      reasons: assessment.reasons,
    });
  }

  const preState = rows.filter((row) => {
    if (groupFilter && row.group.toLowerCase() !== groupFilter) return false;
    if (query) {
      const hay = `${row.uuid} ${row.name} ${row.group} ${row.region} ${row.ipv4}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  const counts = { offline: 0, alert: 0, stale: 0, unknown: 0, healthy: 0 };
  const groups = {};
  for (let i = 0; i < preState.length; i += 1) {
    const r = preState[i];
    counts[r.state] = (counts[r.state] || 0) + 1;
    const g = r.group || "";
    groups[g] = (groups[g] || 0) + 1;
  }

  const filtered = preState.filter((r) => {
    if (stateFilter === "all") return true;
    if (stateFilter === "issues") return r.state !== "healthy";
    return r.state === stateFilter;
  });

  filtered.sort((a, b) => {
    if (resolvedSort === "severity") {
      const d = STATE_PRIORITY.indexOf(a.state) - STATE_PRIORITY.indexOf(b.state);
      if (d !== 0) return d;
    } else if (resolvedSort !== "name") {
      const av = a[resolvedSort];
      const bv = b[resolvedSort];
      if (av === null && bv !== null) return 1;
      if (av !== null && bv === null) return -1;
      if (av !== null && bv !== null && av !== bv) return bv - av;
    }
    const nameCmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    return nameCmp !== 0 ? nameCmp : a.uuid.localeCompare(b.uuid);
  });

  const pageRows = filtered.slice(offset, offset + limit);
  return {
    total_visible: visibleUuids.length,
    total_operable: rows.filter((r) => r.can_operate).length,
    matched: filtered.length,
    counts,
    groups,
    offset,
    limit,
    next_offset: offset + pageRows.length < filtered.length ? offset + pageRows.length : null,
    rows: pageRows,
  };
}

async function getNodeDetail(komari, visibleNode) {
  const stats = await komari.getNodesLatestStatus([visibleNode.uuid]);
  const st = stats[visibleNode.uuid] || {};
  const online = typeof st.online === "boolean" ? st.online : null;
  const metrics = computeStatusMetrics(visibleNode, st);
  const assessment = assessNodeState(online, st.time, metrics, 90, 180, Date.now());
  return {
    node: visibleNode,
    can_operate: Boolean(visibleNode.can_operate),
    online,
    time: st.time || null,
    state: assessment.state,
    reasons: assessment.reasons,
    metrics,
  };
}

function summarizeSeries(records, currentNode) {
  if (!Array.isArray(records) || records.length === 0) {
    return {
      samples: 0,
      first_time: null,
      last_time: null,
      max_gap_seconds: null,
      cpu: null,
      ram: null,
      disk: null,
      load: null,
      network: null,
      notes: ["No historical samples in window"],
    };
  }

  const sorted = records
    .map((r) => ({ r, ts: Date.parse(r.time) }))
    .filter((x) => Number.isFinite(x.ts))
    .sort((a, b) => a.ts - b.ts);

  let maxGap = 0;
  for (let i = 1; i < sorted.length; i += 1) {
    const gap = (sorted[i].ts - sorted[i - 1].ts) / 1000;
    if (gap > maxGap) maxGap = gap;
  }

  const agg = () => ({ count: 0, sum: 0, min: Infinity, max: -Infinity, peak_time: null });
  const cpuAgg = agg();
  const ramBytesAgg = agg();
  const ramPctExact = agg();
  const ramPctEst = agg();
  const diskBytesAgg = agg();
  const diskPctExact = agg();
  const diskPctEst = agg();
  const loadAgg = agg();
  const netInAgg = agg();
  const netOutAgg = agg();

  const curMemTotal = finiteNumber(currentNode && currentNode.mem_total);
  const curDiskTotal = finiteNumber(currentNode && currentNode.disk_total);

  function push(bucket, val, timeStr) {
    if (val === null || val === undefined || !Number.isFinite(val)) return;
    bucket.count += 1;
    bucket.sum += val;
    if (val < bucket.min) bucket.min = val;
    if (val > bucket.max) {
      bucket.max = val;
      bucket.peak_time = timeStr;
    }
  }

  for (let i = 0; i < sorted.length; i += 1) {
    const rec = sorted[i].r;
    const t = rec.time;
    const cpu = finiteNumber(rec.cpu);
    if (cpu !== null && cpu >= 0 && cpu <= 100) push(cpuAgg, cpu, t);

    const ram = finiteNumber(rec.ram);
    const ramTotal = finiteNumber(rec.ram_total);
    if (ram !== null && ram >= 0) {
      push(ramBytesAgg, ram, t);
      if (ramTotal !== null && ramTotal > 0) {
        push(ramPctExact, (ram / ramTotal) * 100, t);
      } else if (curMemTotal !== null && curMemTotal > 0) {
        push(ramPctEst, (ram / curMemTotal) * 100, t);
      }
    }

    const disk = finiteNumber(rec.disk);
    const diskTotal = finiteNumber(rec.disk_total);
    if (disk !== null && disk >= 0) {
      push(diskBytesAgg, disk, t);
      if (diskTotal !== null && diskTotal > 0) {
        push(diskPctExact, (disk / diskTotal) * 100, t);
      } else if (curDiskTotal !== null && curDiskTotal > 0) {
        push(diskPctEst, (disk / curDiskTotal) * 100, t);
      }
    }

    push(loadAgg, finiteNumber(rec.load), t);
    push(netInAgg, finiteNumber(rec.net_in), t);
    push(netOutAgg, finiteNumber(rec.net_out), t);
  }

  function finish(bucket) {
    if (bucket.count === 0) return null;
    return {
      avg: round2(bucket.sum / bucket.count),
      min: round2(bucket.min),
      max: round2(bucket.max),
      peak_time: bucket.peak_time,
    };
  }

  const notes = [];
  if (ramPctEst.count > 0 && ramPctExact.count === 0) {
    notes.push("Historical ram_total was 0; ram_estimated_percent uses current node mem_total");
  }
  if (diskPctEst.count > 0 && diskPctExact.count === 0) {
    notes.push("Historical disk_total was 0; disk_estimated_percent uses current node disk_total");
  }

  return {
    samples: sorted.length,
    first_time: sorted.length > 0 ? sorted[0].r.time : null,
    last_time: sorted.length > 0 ? sorted[sorted.length - 1].r.time : null,
    max_gap_seconds: sorted.length > 1 ? Math.round(maxGap) : 0,
    cpu_percent: finish(cpuAgg),
    ram_bytes: finish(ramBytesAgg),
    ram_percent: finish(ramPctExact),
    ram_estimated_percent: finish(ramPctEst),
    disk_bytes: finish(diskBytesAgg),
    disk_percent: finish(diskPctExact),
    disk_estimated_percent: finish(diskPctEst),
    load: finish(loadAgg),
    net_in_bps: finish(netInAgg),
    net_out_bps: finish(netOutAgg),
    notes,
  };
}

async function getNodeHistory(komari, visibleNode, args) {
  const hours = clampInt(args && args.hours, 1, 168, 24);
  const compare = args && typeof args.compare === "boolean" ? args.compare : true;

  let endMs = Date.now();
  if (args && args.end) {
    const parsed = Date.parse(args.end);
    if (!Number.isFinite(parsed)) {
      throw new Error("end must be a valid RFC3339 timestamp with timezone");
    }
    endMs = parsed;
  }
  const windowMs = hours * 3600 * 1000;
  const startMs = endMs - windowMs;

  const currentResp = await komari.getRecords({
    type: "load",
    uuid: visibleNode.uuid,
    start: new Date(startMs).toISOString(),
    end: new Date(endMs).toISOString(),
    maxCount: 2000,
  });
  const currentRecs =
    currentResp && currentResp.records && Array.isArray(currentResp.records[visibleNode.uuid])
      ? currentResp.records[visibleNode.uuid]
      : [];
  const currentSummary = summarizeSeries(currentRecs, visibleNode);

  let previousSummary = null;
  let delta = null;
  if (compare) {
    const prevStartMs = startMs - windowMs;
    const prevResp = await komari.getRecords({
      type: "load",
      uuid: visibleNode.uuid,
      start: new Date(prevStartMs).toISOString(),
      end: new Date(startMs).toISOString(),
      maxCount: 2000,
    });
    const prevRecs =
      prevResp && prevResp.records && Array.isArray(prevResp.records[visibleNode.uuid])
        ? prevResp.records[visibleNode.uuid]
        : [];
    previousSummary = summarizeSeries(prevRecs, visibleNode);
    const diffAvg = (a, b) => (a && b && a.avg !== null && b.avg !== null ? round2(a.avg - b.avg) : null);
    delta = {
      cpu_avg_diff: diffAvg(currentSummary.cpu_percent, previousSummary.cpu_percent),
      ram_avg_diff: diffAvg(
        currentSummary.ram_percent || currentSummary.ram_estimated_percent,
        previousSummary.ram_percent || previousSummary.ram_estimated_percent
      ),
      disk_avg_diff: diffAvg(
        currentSummary.disk_percent || currentSummary.disk_estimated_percent,
        previousSummary.disk_percent || previousSummary.disk_estimated_percent
      ),
      load_avg_diff: diffAvg(currentSummary.load, previousSummary.load),
    };
  }

  return {
    uuid: visibleNode.uuid,
    name: visibleNode.name || visibleNode.uuid,
    hours,
    window: { from: new Date(startMs).toISOString(), to: new Date(endMs).toISOString() },
    current: currentSummary,
    previous: previousSummary,
    delta,
  };
}

async function getNodePing(komari, visibleNode, args) {
  const hours = clampInt(args && args.hours, 1, 168, 24);
  const taskId = args && args.task_id !== undefined && args.task_id !== null ? Number(args.task_id) : -1;
  const end = new Date();
  const start = new Date(end.getTime() - hours * 3600 * 1000);

  const resp = await komari.getRecords({
    type: "ping",
    uuid: visibleNode.uuid,
    task_id: Number.isInteger(taskId) && taskId > 0 ? taskId : -1,
    start: start.toISOString(),
    end: end.toISOString(),
    maxCount: 2000,
  });

  const tasks = Array.isArray(resp && resp.tasks) ? resp.tasks : [];
  return {
    uuid: visibleNode.uuid,
    name: visibleNode.name || visibleNode.uuid,
    hours,
    from: (resp && resp.from) || start.toISOString(),
    to: (resp && resp.to) || end.toISOString(),
    record_count: (resp && resp.count) || 0,
    tasks: tasks.map((t) => ({
      id: t.id,
      name: t.name,
      type: t.type,
      interval: t.interval,
      loss_percent: round2(t.loss),
      min_ms: t.min,
      max_ms: t.max,
      avg_ms: t.avg,
      latest_ms: t.latest,
      p50_ms: t.p50,
      p99_ms: t.p99,
      total: t.total,
    })),
  };
}

async function triageNodes(komari, visibleNodesList, args) {
  const hours = clampInt(args && args.hours, 1, 168, 6);
  const results = await Promise.all(
    visibleNodesList.map(async (node) => {
      const [detail, history, ping] = await Promise.all([
        getNodeDetail(komari, node),
        getNodeHistory(komari, node, { hours, compare: true }),
        getNodePing(komari, node, { hours }),
      ]);
      const gaps = [];
      if (detail.online !== true) gaps.push(`Node state is ${detail.state}`);
      if (history.current.samples === 0) gaps.push(`No load history samples in last ${hours}h`);
      if (ping.tasks.length === 0) gaps.push(`No ping tasks/records in last ${hours}h`);
      return {
        uuid: node.uuid,
        name: node.name || node.uuid,
        state: detail.state,
        reasons: detail.reasons,
        snapshot: detail.metrics,
        history_current: history.current,
        history_delta: history.delta,
        ping_tasks: ping.tasks,
        evidence_gaps: gaps,
      };
    })
  );
  return {
    hours,
    count: results.length,
    nodes: results,
  };
}

module.exports = {
  getFleetStatus,
  getNodeDetail,
  getNodeHistory,
  getNodePing,
  triageNodes,
  computeStatusMetrics,
  summarizeSeries,
};
