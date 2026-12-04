"use strict";

// All examples and screenshots are local presentation content. No cloud APIs are called.
const productViews = {
  dashboard: {
    src: "images/dashboard.png",
    alt: "CloudCompliance dashboard showing control mappings, a drift finding, and report history from a LocalStack demonstration.",
    caption:
      "The dashboard: controls, drift findings, and evidence history in one view.",
  },
  drift: {
    src: "images/cli-drift-detection.png",
    alt: "Actual CloudCompliance terminal output showing infrastructure drift detection.",
    caption:
      "Drift detection: compare live AWS inventory with the resources in Terraform state.",
  },
  report: {
    src: "images/cli-compliance-report.png",
    alt: "Actual CloudCompliance terminal output showing a compliance evidence report.",
    caption:
      "Evidence reports: inspect the checks and resource mappings behind a result.",
  },
};

const workflows = {
  inspect: {
    code: "# Inspect two AWS regions\ncloudcompliance scan --live \\\n  --regions us-east-1,eu-west-1\n\n# Or evaluate an existing Terraform state\ncloudcompliance --tfstate ./terraform.tfstate \\\n  report --framework soc2",
    title: "Read the infrastructure you already have.",
    note: "Live scanning uses your AWS credentials to query inventory. State-based reports work with a local file or an S3 state URI.",
  },
  review: {
    code: "# Compare live resources with Terraform state\ncloudcompliance drift\n\n# Preview remediation without making changes\ncloudcompliance remediate --dry-run\n\n# Review findings before taking action",
    title: "Review before changing infrastructure.",
    note: "Drift detection identifies deleted and unmanaged resources. A remediation dry run lets you inspect planned actions before executing them.",
  },
  record: {
    code: "# Generate evidence and code-scanning output\ncloudcompliance report --framework soc2 \\\n  --pdf --sarif\n\n# Export the saved score history\ncloudcompliance history --export",
    title: "Keep evidence you can return to.",
    note: "Export JSON, Markdown, PDF, and SARIF reports. Saved score history gives you a record of the assessments you have run.",
  },
};

const controls = {
  soc2: [
    ["CC6.1", "Network isolation"],
    ["CC6.2", "Authentication controls"],
    ["CC6.3", "Access revocation"],
    ["CC6.6", "Transmission protection"],
    ["CC6.7", "Encryption and data protection"],
    ["CC7.1", "Continuous monitoring"],
    ["CC7.2", "Audit logging"],
    ["CC7.3", "Security event detection"],
    ["CC8.1", "Change management"],
    ["A1.1", "Backup and retention"],
  ],
  hipaa: [
    ["164.312(a)(1)", "Access control"],
    ["164.312(a)(2)(iv)", "Encryption and decryption"],
    ["164.312(b)", "Audit controls"],
  ],
  pcidss: [
    ["Req-1", "Network security controls"],
    ["Req-3", "Stored account data protection"],
    ["Req-8", "Identification and authentication"],
  ],
};

const starts = {
  state: {
    title: "An existing Terraform project",
    code: "# Install the toolkit\npython -m pip install cloudcompliance\n\n# Generate evidence from your state file\ncloudcompliance --tfstate ./terraform.tfstate \\\n  report --framework soc2 --pdf --sarif\n\n# Review saved report history\ncloudcompliance history",
    note: "Run from your project directory, or replace the state path with your own. Reports are written to the compliance/ directory.",
  },
  live: {
    title: "An AWS account with read access",
    code: "# Install the toolkit\npython -m pip install cloudcompliance\n\n# Use your configured AWS credentials\ncloudcompliance scan --live \\\n  --framework soc2 --pdf --sarif\n\n# Specify more than one region if needed\n# --regions us-east-1,eu-west-1",
    note: "Configure AWS credentials with permission to read the resources being assessed. Live scanning queries inventory; it does not deploy infrastructure.",
  },
};

let selectedFramework = "soc2";
let controlsExpanded = false;

function activateTab(button) {
  const list = button.closest('[role="tablist"]');
  list.querySelectorAll('[role="tab"]').forEach((tab) => {
    const active = tab === button;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
  });
  document
    .getElementById(button.getAttribute("aria-controls"))
    .setAttribute("aria-labelledby", button.id);
}

function renderControls() {
  const items = controls[selectedFramework];
  const visible = controlsExpanded ? items : items.slice(0, 5);
  const list = document.getElementById("control-list");
  list.replaceChildren();
  visible.forEach(([id, name]) => {
    const row = document.createElement("div");
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = id;
    description.textContent = name;
    row.append(term, description);
    list.append(row);
  });
  document.getElementById("mapping-count").textContent =
    `${items.length} mappings`;
  const expand = document.getElementById("expand-controls");
  expand.hidden = items.length <= 5;
  expand.setAttribute("aria-expanded", String(controlsExpanded));
  expand.firstChild.textContent = controlsExpanded
    ? "Show fewer mappings"
    : `View all ${items.length} mappings`;
}

document.querySelectorAll("[data-product]").forEach((button) =>
  button.addEventListener("click", () => {
    activateTab(button);
    const view = productViews[button.dataset.product];
    const image = document.getElementById("product-screenshot");
    image.src = view.src;
    image.alt = view.alt;
    // The source screenshots have different aspect ratios; let the image retain its own.
    image.removeAttribute("width");
    image.removeAttribute("height");
    document
      .getElementById("product-panel")
      .classList.toggle(
        "terminal-view",
        button.dataset.product !== "dashboard",
      );
    document.getElementById("screenshot-caption").textContent = view.caption;
    document.getElementById("screenshot-link").href = view.src;
  }),
);

document.querySelectorAll("[data-workflow]").forEach((button) =>
  button.addEventListener("click", () => {
    activateTab(button);
    const workflow = workflows[button.dataset.workflow];
    document.getElementById("workflow-code").textContent = workflow.code;
    document.getElementById("workflow-note-title").textContent = workflow.title;
    document.getElementById("workflow-note").textContent = workflow.note;
  }),
);

document.querySelectorAll("[data-framework]").forEach((button) =>
  button.addEventListener("click", () => {
    activateTab(button);
    selectedFramework = button.dataset.framework;
    controlsExpanded = false;
    renderControls();
  }),
);

document.getElementById("expand-controls").addEventListener("click", () => {
  controlsExpanded = !controlsExpanded;
  renderControls();
});

document.querySelectorAll("[data-start]").forEach((button) =>
  button.addEventListener("click", () => {
    activateTab(button);
    const start = starts[button.dataset.start];
    document.getElementById("quickstart-filename").textContent = start.title;
    document.getElementById("quickstart-code").textContent = start.code;
    document.getElementById("quickstart-note").textContent = start.note;
  }),
);

// Roving tab focus supports keyboard navigation without adding every tab to the tab order.
document.querySelectorAll('[role="tablist"]').forEach((list) =>
  list.addEventListener("keydown", (event) => {
    const vertical = list.getAttribute("aria-orientation") === "vertical";
    const previous = vertical ? "ArrowUp" : "ArrowLeft";
    const next = vertical ? "ArrowDown" : "ArrowRight";
    if (![previous, next, "Home", "End"].includes(event.key)) return;
    const tabs = [...list.querySelectorAll('[role="tab"]')];
    let index = tabs.indexOf(document.activeElement);
    if (index < 0) return;
    event.preventDefault();
    if (event.key === "Home") index = 0;
    else if (event.key === "End") index = tabs.length - 1;
    else
      index =
        (index + (event.key === next ? 1 : -1) + tabs.length) % tabs.length;
    tabs[index].focus();
    tabs[index].click();
  }),
);

let statusTimeout;
function announce(message) {
  const status = document.getElementById("copy-status");
  status.textContent = message;
  status.classList.add("visible");
  clearTimeout(statusTimeout);
  statusTimeout = setTimeout(() => status.classList.remove("visible"), 2400);
}

document.querySelectorAll("[data-copy-target]").forEach((button) =>
  button.addEventListener("click", async () => {
    const text = document
      .getElementById(button.dataset.copyTarget)
      .textContent.trim();
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const range = document.createRange();
        range.selectNodeContents(
          document.getElementById(button.dataset.copyTarget),
        );
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        announce("Command selected. Press Ctrl+C or ⌘C to copy.");
        return;
      }
      announce("Copied to clipboard");
    } catch {
      announce("Copy unavailable. Select and copy the command.");
    }
  }),
);

const menuToggle = document.querySelector(".menu-toggle");
const menu = document.getElementById("main-nav");
function closeMenu() {
  menuToggle.setAttribute("aria-expanded", "false");
  menuToggle.setAttribute("aria-label", "Open navigation");
  menu.classList.remove("open");
}
menuToggle.addEventListener("click", () => {
  const open = menuToggle.getAttribute("aria-expanded") !== "true";
  menuToggle.setAttribute("aria-expanded", String(open));
  menuToggle.setAttribute(
    "aria-label",
    open ? "Close navigation" : "Open navigation",
  );
  menu.classList.toggle("open", open);
});
menu
  .querySelectorAll("a")
  .forEach((link) => link.addEventListener("click", closeMenu));
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && menu.classList.contains("open")) {
    closeMenu();
    menuToggle.focus();
  }
});
