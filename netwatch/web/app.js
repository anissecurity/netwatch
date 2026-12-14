const network = document.querySelector("#network");
const authorization = document.querySelector("#authorized");
const scanButton = document.querySelector("#scan");
const status = document.querySelector("#status");
const summary = document.querySelector("#summary");
const resultsBody = document.querySelector("#results-body");
const networkMap = document.querySelector("#network-map");
const networkMapSummary = document.querySelector("#network-map-summary");
const networkStage = document.querySelector("#network-stage");
const networkPlane = document.querySelector("#network-plane");
const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
let hasScopes = false;

function setStatus(message, failed = false) {
  status.textContent = message;
  status.classList.toggle("error", failed);
}

function updateScanButton() {
  scanButton.disabled = !hasScopes || !authorization.checked;
}

function renderReport(report) {
  if (!report) return;
  summary.textContent = `${report.responsive_hosts} responding · ${report.elapsed_seconds}s`;
  const rows = report.hosts.filter((host) => host.open_ports.length > 0);
  renderNetworkMap(rows);
  if (rows.length === 0) {
    resultsBody.className = "empty";
    resultsBody.textContent = "No hosts responded on the selected common TCP ports.";
    return;
  }

  const wrapper = document.createElement("div");
  wrapper.className = "table-wrap";
  const table = document.createElement("table");
  table.innerHTML = "<thead><tr><th>PRIVATE ADDRESS</th><th>RESPONDING TCP PORTS</th></tr></thead>";
  const body = document.createElement("tbody");
  for (const host of rows) {
    const row = document.createElement("tr");
    const address = document.createElement("td");
    address.textContent = host.address;
    const ports = document.createElement("td");
    ports.textContent = host.open_ports.map((item) => `${item.port} · ${item.service}`).join(", ");
    row.append(address, ports);
    body.append(row);
  }
  table.append(body);
  wrapper.append(table);
  resultsBody.className = "";
  resultsBody.replaceChildren(wrapper);
}

function renderNetworkMap(hosts) {
  networkPlane.querySelectorAll(".map-node").forEach((node) => node.remove());
  networkMap.hidden = hosts.length === 0;
  if (hosts.length === 0) return;

  const visibleHosts = hosts.slice(0, 12);
  networkMapSummary.textContent = `${hosts.length} responding · showing ${visibleHosts.length}`;
  visibleHosts.forEach((host, index) => {
    const node = document.createElement("span");
    node.className = `map-node map-node-${index + 1}`;
    node.textContent = host.address;
    node.title = `${host.address} · ${host.open_ports.map((item) => item.port).join(", ")} open ports`;
    networkPlane.append(node);
  });
}

const tiltClasses = [
  "tilt-up", "tilt-down", "tilt-left", "tilt-right",
  "tilt-up-left", "tilt-up-right", "tilt-down-left", "tilt-down-right",
];

networkStage.addEventListener("pointermove", (event) => {
  if (prefersReducedMotion.matches) return;
  const bounds = networkStage.getBoundingClientRect();
  const x = (event.clientX - bounds.left) / bounds.width - 0.5;
  const y = (event.clientY - bounds.top) / bounds.height - 0.5;
  const horizontal = x < -0.15 ? "left" : x > 0.15 ? "right" : "";
  const vertical = y < -0.15 ? "up" : y > 0.15 ? "down" : "";
  networkPlane.classList.remove(...tiltClasses);
  const direction = [vertical, horizontal].filter(Boolean).join("-");
  if (direction) networkPlane.classList.add(`tilt-${direction}`);
});

networkStage.addEventListener("pointerleave", () => {
  networkPlane.classList.remove(...tiltClasses);
});

async function loadScopes() {
  try {
    const response = await fetch("/api/scopes", { headers: { Accept: "application/json" } });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not load the local allowlist.");
    network.replaceChildren();
    for (const cidr of data.authorized_cidrs) {
      const option = document.createElement("option");
      option.value = cidr;
      option.textContent = cidr;
      network.append(option);
    }
    if (data.authorized_cidrs.length === 0) {
      const option = document.createElement("option");
      option.textContent = "No CIDRs configured — edit netwatch.json";
      network.append(option);
      setStatus("Add an authorized private CIDR to netwatch.json, then restart NetWatch.");
    }
    hasScopes = data.authorized_cidrs.length > 0;
    network.disabled = !hasScopes;
    updateScanButton();
  } catch (error) {
    setStatus(error.message, true);
  }
}

authorization.addEventListener("change", () => {
  updateScanButton();
});

scanButton.addEventListener("click", async () => {
  if (!authorization.checked || !network.value) {
    setStatus("Choose a configured network and confirm authorization first.", true);
    return;
  }
  scanButton.disabled = true;
  setStatus("Scanning the selected private subnet at a limited rate. Please wait…");
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ network: network.value, authorized: authorization.checked }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The scan could not be completed.");
    renderReport(data.report);
    setStatus(`Finished. Checked ${data.report.addresses_checked} addresses in ${data.report.elapsed_seconds}s.`);
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    updateScanButton();
  }
});

loadScopes();
