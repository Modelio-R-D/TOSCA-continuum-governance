#!/usr/bin/env python3
"""
tosca_audit.py
──────────────
Analyses a TOSCA YAML topology file and produces an architectural audit:
detects weaknesses, risks, and misconfigurations across the continuum.

Dependencies:
    pip install pyyaml

Usage:
    python3 tosca_audit.py <input.yaml> [--format text|html|json] [--output file]
    python3 tosca_audit.py <input.yaml>                      # text report to stdout
    python3 tosca_audit.py <input.yaml> --format html        # HTML report to stdout
    python3 tosca_audit.py <input.yaml> --format html --output audit.html
    python3 tosca_audit.py <input.yaml> --format json        # JSON (CI/CD pipelines)

python tosca_audit.py topology.yaml

Exit codes (for CI/CD integration):
    0  — no CRITICAL findings
    1  — at least one CRITICAL finding
    2  — YAML parse error or file not found

Audit rules implemented:
    ARCH-001  ARMv7 32-bit node — no 64-bit Docker image support
    ARCH-002  ARMv7 node in K3s cluster — scheduling risk without taints
    ARCH-003  Mixed 32/64-bit architectures in same K3s cluster
    ARCH-004  x86_64 node in bare-metal cluster — no orchestrator
    MEM-001   RAM < 1 GiB — high OOM risk under container workloads
    MEM-002   RAM < 2 GiB in K3s agent — K3s itself needs ~300 MiB
    MEM-003   Severe imbalance between K3s server and agents (ratio > 100×)
    ACCEL-001 Single NPU in entire continuum — SPOF for inference workloads
    ACCEL-002 Single FPGA fabric model — no diversity / redundancy
    ACCEL-003 Accelerator node with very low RAM — underutilisation risk
    ORCH-001  Cluster with no orchestrator defined
    ORCH-002  Liqo enabled but only one cluster has it — federation incomplete
    ORCH-003  K3s cluster with no server node defined
    ORCH-004  K3s cluster with no agent nodes
    REDUND-001 Only one node of a given architecture in the continuum
    REDUND-002 Cluster with a single compute node — no redundancy
    SCALE-001  Scaling policy max_instances matches default — not actually scalable
    SCALE-002  Input constraint range too narrow for realistic scaling
    CPU-001   Very low core count (< 2) for a cluster node
    CPU-002   CPU frequency < 1 GHz — limited for real-time workloads
    COMPAT-001 ARM32 node declared as K3s server (unsupported by K3s v1.24+)

 py tosca_audit.py grid5000_toulouse.yaml --output AuditReportGrid5000Toulouse.html
py tosca_audit.py grid5000_toulouse.yaml --output AuditReportGrid5000Toulouse.html
✓  Audit written to: AuditReportGrid5000Toulouse.html

"""

import sys
import json
import argparse
import html as html_mod
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional
import yaml

# ─────────────────────────────────────────────────────────────────────────────
# SEVERITY & FINDING
# ─────────────────────────────────────────────────────────────────────────────

CRITICAL = "CRITICAL"
WARNING  = "WARNING"
INFO     = "INFO"
OK       = "OK"

SEV_ORDER = {CRITICAL: 0, WARNING: 1, INFO: 2, OK: 3}

SEV_EMOJI = {CRITICAL: "🔴", WARNING: "⚠️ ", INFO: "🟡", OK: "✅"}
SEV_COLOR = {CRITICAL: "#ef4444", WARNING: "#f59e0b", INFO: "#3b82f6", OK: "#10b981"}
SEV_BG    = {CRITICAL: "#fef2f2", WARNING: "#fffbeb", INFO: "#eff6ff", OK: "#f0fdf4"}
SEV_BORDER= {CRITICAL: "#fca5a5", WARNING: "#fcd34d", INFO: "#93c5fd", OK: "#86efac"}


@dataclass
class Finding:
    rule_id:    str
    severity:   str
    target:     str          # node / cluster / continuum
    title:      str
    detail:     str
    suggestion: str = ""
    category:   str = ""

    def sort_key(self):
        return (SEV_ORDER[self.severity], self.category, self.rule_id)


# ─────────────────────────────────────────────────────────────────────────────
# TOPOLOGY PARSER
# ─────────────────────────────────────────────────────────────────────────────

def parse_topology(tosca_data: dict) -> dict:
    """Extract a flat, easy-to-query view of the topology."""
    topology       = tosca_data.get("topology_template", {}) or {}
    node_templates = topology.get("node_templates", {}) or {}
    policies       = topology.get("policies", []) or []
    inputs         = topology.get("inputs", {}) or {}
    groups         = topology.get("groups", {}) or {}

    clusters: dict[str, dict] = {}
    computes: dict[str, dict] = {}

    for name, node in node_templates.items():
        ntype = node.get("type", "")
        props = node.get("properties", {}) or {}
        if "Cluster" in ntype:
            clusters[name] = {"name": props.get("cluster_name", name),
                               "props": props, "node": node}
        elif "Compute" in ntype:
            computes[name] = {"props": props, "node": node}

    # Map compute → cluster
    node_cluster: dict[str, str] = {}
    for nname, nd in computes.items():
        for req in (nd["node"].get("requirements") or []):
            if not isinstance(req, dict): continue
            for _, rv in req.items():
                parent = rv.get("node") if isinstance(rv, dict) else rv
                if parent in clusters:
                    node_cluster[nname] = parent

    # Map cluster → list of compute nodes
    cluster_nodes: dict[str, list] = {c: [] for c in clusters}
    for nname, cname in node_cluster.items():
        cluster_nodes.setdefault(cname, []).append(nname)

    return {
        "clusters":     clusters,
        "computes":     computes,
        "node_cluster": node_cluster,
        "cluster_nodes":cluster_nodes,
        "policies":     policies,
        "inputs":       inputs,
        "groups":       groups,
        "meta":         tosca_data.get("metadata", {}) or {},
        "tosca_version":tosca_data.get("tosca_definitions_version", ""),
    }


def arch(props: dict) -> str:
    return (props.get("cpu_info", {}) or {}).get("architecture", "").lower()

def is_arm32(props: dict) -> bool:
    a = arch(props)
    return "armv7" in a or "arm32" in a

def is_arm64(props: dict) -> bool:
    a = arch(props)
    return "aarch64" in a or "arm64" in a

def is_x86(props: dict) -> bool:
    return "x86" in arch(props)

def ram(props: dict) -> float:
    return float(props.get("ram_gib") or 0)

def cores(props: dict) -> int:
    return int((props.get("cpu_info", {}) or {}).get("num_cores") or 0)

def freq(props: dict) -> float:
    return float((props.get("cpu_info", {}) or {}).get("max_frequency_ghz") or 0)

def role(props: dict) -> str:
    return (props.get("node_role") or "standalone").lower()

def orchestrator(cluster_props: dict) -> str:
    return (cluster_props.get("orchestrator") or "").lower()

def accel_type(props: dict) -> str:
    return ((props.get("accelerator") or {}).get("type") or "").upper()

def accel_fabric(props: dict) -> str:
    return (props.get("accelerator") or {}).get("fabric") or ""


# ─────────────────────────────────────────────────────────────────────────────
# AUDIT RULES
# ─────────────────────────────────────────────────────────────────────────────

def audit(topo: dict) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_id, severity, target, title, detail, suggestion="", category=""):
        findings.append(Finding(rule_id, severity, target, title, detail, suggestion, category))

    clusters      = topo["clusters"]
    computes      = topo["computes"]
    node_cluster  = topo["node_cluster"]
    cluster_nodes = topo["cluster_nodes"]
    policies      = topo["policies"]
    inputs        = topo["inputs"]

    # ── Per-node rules ────────────────────────────────────────────────────

    # Global accelerator inventory
    all_npu_nodes  = [n for n, d in computes.items() if accel_type(d["props"]) == "NPU"]
    all_fpga_nodes = [n for n, d in computes.items() if accel_type(d["props"]) == "FPGA"]
    all_fabrics    = [accel_fabric(d["props"]) for d in computes.values() if accel_fabric(d["props"])]

    for nname, nd in computes.items():
        p   = nd["props"]
        cname = node_cluster.get(nname, "—")
        cprops = clusters.get(cname, {}).get("props", {}) if cname in clusters else {}
        orch = orchestrator(cprops)
        r    = role(p)
        ram_gib = ram(p)
        n_cores = cores(p)
        f_ghz   = freq(p)

        # ARCH-001
        if is_arm32(p):
            add("ARCH-001", CRITICAL, nname,
                "ARMv7 32-bit — no 64-bit Docker support",
                f"Node '{nname}' uses ARMv7 (AArch32). Modern Docker images (linux/amd64, "
                f"linux/arm64) will not run. Only linux/arm/v7 images are compatible, "
                f"which excludes the majority of current container registries.",
                "Use multi-arch manifests explicitly, or replace with an AArch64 board for container workloads.",
                "ARCH")

        # ARCH-002
        if is_arm32(p) and "k3s" in orch:
            add("ARCH-002", CRITICAL, nname,
                "ARMv7 node in K3s cluster — scheduling risk",
                f"K3s v1.24+ dropped official ARMv7 support. Node '{nname}' in cluster "
                f"'{cname}' may fail to run K3s binaries or container runtimes correctly. "
                f"Requires taints/tolerations to prevent accidental pod scheduling.",
                "Add node taint 'arch=arm32:NoSchedule' and require explicit toleration on ARM32-capable workloads.",
                "ARCH")

        # COMPAT-001
        if is_arm32(p) and r == "server" and "k3s" in orch:
            add("COMPAT-001", CRITICAL, nname,
                "ARM32 node declared as K3s server — unsupported",
                f"K3s server role on ARMv7 is not supported since K3s v1.24. "
                f"Node '{nname}' is declared as server in cluster '{cname}'.",
                "Reassign K3s server role to an x86_64 or AArch64 node.",
                "COMPAT")

        # ARCH-004
        if is_x86(p) and "bare" in orch:
            add("ARCH-004", INFO, nname,
                "x86_64 node in bare-metal cluster — no orchestration",
                f"Node '{nname}' is a high-performance x86_64 node in cluster '{cname}' "
                f"which has no orchestrator. Workload placement and lifecycle are fully manual.",
                "Consider adding K3s or a lightweight orchestrator to leverage this node's capacity programmatically.",
                "ORCH")

        # MEM-001
        if 0 < ram_gib < 1.0:
            add("MEM-001", CRITICAL, nname,
                f"RAM critically low ({ram_gib} GiB) — high OOM risk",
                f"Node '{nname}' has only {ram_gib} GiB RAM. After OS and K3s agent overhead "
                f"(~300 MiB), usable RAM for workloads is under 200 MiB. Any non-trivial "
                f"container will trigger OOM kills.",
                "Reserve this node exclusively for lightweight FPGA-accelerated tasks. Set K3s resource limits explicitly.",
                "MEM")

        # MEM-002
        if 1.0 <= ram_gib < 2.0 and r == "agent" and "k3s" in orch:
            add("MEM-002", WARNING, nname,
                f"RAM marginal for K3s agent ({ram_gib} GiB)",
                f"Node '{nname}' has {ram_gib} GiB. K3s agent + containerd use ~300–500 MiB, "
                f"leaving limited headroom for actual workloads.",
                "Limit pod count to 1–2 per node and set explicit memory requests/limits in workload manifests.",
                "MEM")

        # CPU-001
        if 0 < n_cores < 2:
            add("CPU-001", WARNING, nname,
                f"Single-core node ({n_cores} core) — limited parallelism",
                f"Node '{nname}' has only {n_cores} core(s). Running a container runtime "
                f"alongside application workloads on a single core causes contention.",
                "Reserve single-core nodes for dedicated bare-metal tasks only, not container workloads.",
                "CPU")

        # CPU-002
        if 0 < f_ghz < 1.0:
            add("CPU-002", INFO, nname,
                f"CPU frequency below 1 GHz ({f_ghz} GHz)",
                f"Node '{nname}' runs at {f_ghz} GHz. This may be insufficient for "
                f"latency-sensitive or compute-intensive workloads beyond basic FPGA offloading.",
                "Route CPU-bound workloads to higher-frequency nodes; use FPGA fabric for compute.",
                "CPU")

        # ACCEL-003
        if accel_type(p) and ram_gib < 2.0:
            add("ACCEL-003", WARNING, nname,
                f"Accelerator node with low RAM ({ram_gib} GiB) — underutilisation risk",
                f"Node '{nname}' has a {accel_type(p)} accelerator but only {ram_gib} GiB RAM. "
                f"Data transfer buffers between PS and PL compete with OS and runtime memory.",
                "Pre-allocate CMA (Contiguous Memory Allocator) regions carefully in the kernel boot args.",
                "ACCEL")

    # ── Per-cluster rules ─────────────────────────────────────────────────

    for cname, cd in clusters.items():
        cprops = cd["props"]
        orch   = orchestrator(cprops)
        nodes  = cluster_nodes.get(cname, [])
        cdisp  = cd["name"]

        # ORCH-001
        if not orch:
            add("ORCH-001", INFO, cdisp,
                "No orchestrator defined for cluster",
                f"Cluster '{cdisp}' has no orchestrator property set. "
                f"Workload deployment, scheduling, and lifecycle are entirely manual.",
                "Define orchestrator: bare-metal explicitly, or consider adding K3s for automation.",
                "ORCH")

        # ORCH-003
        if "k3s" in orch:
            server_nodes = [n for n in nodes if role(computes[n]["props"]) == "server"]
            if not server_nodes:
                add("ORCH-003", CRITICAL, cdisp,
                    "K3s cluster with no server node",
                    f"Cluster '{cdisp}' uses K3s but no node has node_role: server. "
                    f"The K3s control plane has no designated host.",
                    "Designate one node (preferably x86_64 or AArch64 with ≥2 GiB RAM) as K3s server.",
                    "ORCH")

        # ORCH-004
        if "k3s" in orch:
            agent_nodes = [n for n in nodes if role(computes[n]["props"]) == "agent"]
            if not agent_nodes:
                add("ORCH-004", WARNING, cdisp,
                    "K3s cluster with no agent nodes",
                    f"Cluster '{cdisp}' has a K3s server but no agent nodes. "
                    f"All workloads will run on the server node.",
                    "Add at least one agent node, or enable workload scheduling on the server node explicitly.",
                    "ORCH")

        # ARCH-003
        if "k3s" in orch:
            has_arm32  = any(is_arm32(computes[n]["props"]) for n in nodes if n in computes)
            has_arm64  = any(is_arm64(computes[n]["props"]) for n in nodes if n in computes)
            has_x86    = any(is_x86(computes[n]["props"])   for n in nodes if n in computes)
            arch_count = sum([has_arm32, has_arm64, has_x86])
            if has_arm32 and arch_count > 1:
                add("ARCH-003", WARNING, cdisp,
                    "Mixed 32/64-bit architectures in K3s cluster",
                    f"Cluster '{cdisp}' mixes ARMv7 (32-bit) with 64-bit architectures. "
                    f"Without explicit nodeSelector/taints, the K3s scheduler may place "
                    f"64-bit-only images on ARM32 nodes, causing silent pull failures.",
                    "Add taints to ARM32 nodes and nodeAffinity rules to all workload manifests.",
                    "ARCH")

        # REDUND-002
        if len(nodes) == 1:
            add("REDUND-002", WARNING, cdisp,
                "Single compute node in cluster — no redundancy",
                f"Cluster '{cdisp}' has only one compute node. Any hardware failure "
                f"takes the entire cluster offline.",
                "Add at least one redundant node, or set up cross-cluster failover via Liqo.",
                "REDUND")

        # MEM-003: server/agent RAM imbalance
        if "k3s" in orch and nodes:
            server_rams = [ram(computes[n]["props"]) for n in nodes
                           if n in computes and role(computes[n]["props"]) == "server"]
            agent_rams  = [ram(computes[n]["props"]) for n in nodes
                           if n in computes and role(computes[n]["props"]) == "agent"]
            if server_rams and agent_rams:
                max_server = max(server_rams)
                min_agent  = min(agent_rams)
                if min_agent > 0 and max_server / min_agent > 100:
                    ratio = int(max_server / min_agent)
                    add("MEM-003", WARNING, cdisp,
                        f"Severe RAM imbalance — server is {ratio}× larger than smallest agent",
                        f"In cluster '{cdisp}', the K3s server has {max_server} GiB RAM "
                        f"while the smallest agent has only {min_agent} GiB. "
                        f"The scheduler may overestimate agent capacity and cause OOM kills.",
                        "Set explicit resource limits and requests on all pods; use LimitRange objects in K3s.",
                        "MEM")

    # ── Continuum-wide rules ──────────────────────────────────────────────

    # ACCEL-001 — single NPU
    if len(all_npu_nodes) == 1:
        add("ACCEL-001", WARNING, "Continuum",
            f"Single NPU node ({all_npu_nodes[0]}) — SPOF for inference workloads",
            f"Only one node in the entire continuum has an NPU ({all_npu_nodes[0]}). "
            f"Any inference pipeline depending on this accelerator has no failover path. "
            f"A hardware failure stops all NPU-dependent workloads.",
            "Document NPU-dependent workloads explicitly. Plan CPU-based fallback inference paths.",
            "ACCEL")
    elif len(all_npu_nodes) == 0:
        add("ACCEL-001", INFO, "Continuum",
            "No NPU found in the continuum",
            "No node declares an NPU accelerator. AI inference workloads must run on CPU or FPGA.",
            "Consider adding an NPU-capable board if inference latency is a requirement.",
            "ACCEL")

    # ACCEL-002 — FPGA fabric diversity
    unique_fabrics = set(all_fabrics)
    if len(unique_fabrics) > 0:
        fabric_counts = {}
        for f in all_fabrics:
            fabric_counts[f] = fabric_counts.get(f, 0) + 1
        single_instance_fabrics = [f for f, c in fabric_counts.items() if c == 1]
        if single_instance_fabrics:
            add("ACCEL-002", INFO, "Continuum",
                f"{len(single_instance_fabrics)} unique FPGA fabric(s) with no redundancy",
                f"The following FPGA fabrics appear only once in the continuum: "
                f"{', '.join(single_instance_fabrics)}. "
                f"A bitstream compiled for one fabric cannot run on another.",
                "Maintain fabric-specific bitstream repositories. Document which workloads target which fabric.",
                "ACCEL")

    # REDUND-001 — single node per architecture
    arch_nodes: dict[str, list] = {}
    for nname, nd in computes.items():
        a = arch(nd["props"])
        arch_nodes.setdefault(a, []).append(nname)

    for a, nodes_of_arch in arch_nodes.items():
        if len(nodes_of_arch) == 1:
            add("REDUND-001", INFO, "Continuum",
                f"Only one {a} node in continuum — no arch-level redundancy",
                f"There is only one node with architecture '{a}': {nodes_of_arch[0]}. "
                f"Workloads pinned to this architecture have no failover.",
                "Document architecture-specific workloads and plan cross-cluster failover via Liqo where possible.",
                "REDUND")

    # ORCH-002 — Liqo partial
    liqo_clusters = [c for c, cd in clusters.items() if cd["props"].get("liqo_enabled")]
    total_clusters = len(clusters)
    if 0 < len(liqo_clusters) < total_clusters:
        non_liqo = [cd["name"] for c, cd in clusters.items() if not cd["props"].get("liqo_enabled")]
        add("ORCH-002", INFO, "Continuum",
            f"Liqo enabled on {len(liqo_clusters)}/{total_clusters} clusters only",
            f"Liqo federation is active on {len(liqo_clusters)} cluster(s) but not on: "
            f"{', '.join(non_liqo)}. Cross-cluster workload offloading is only partially possible.",
            "Evaluate enabling Liqo on ABI and UNIS clusters, or document which workloads stay cluster-local.",
            "ORCH")

    # SCALE-001 — scaling policy where default == max
    for policy_item in policies:
        if not isinstance(policy_item, dict): continue
        for pname, pdef in policy_item.items():
            pdef = pdef or {}
            pprops = pdef.get("properties", {}) or {}
            max_i = pprops.get("max_instances")
            def_i = pprops.get("default_instances")
            # Resolve get_input references
            if isinstance(def_i, dict) and "get_input" in def_i:
                iname = def_i["get_input"]
                idef  = topo["inputs"].get(iname, {}) or {}
                def_i = idef.get("default")
            if max_i is not None and def_i is not None:
                try:
                    if int(def_i) == int(max_i):
                        add("SCALE-001", INFO, pname,
                            f"Scaling policy '{pname}': default already at maximum ({max_i})",
                            f"The default_instances equals max_instances ({max_i}). "
                            f"The policy provides no room to scale up from the default state.",
                            "Lower default_instances or raise max_instances if upward scaling is intended.",
                            "SCALE")
                except (ValueError, TypeError):
                    pass

    # SCALE-002 — input constraint range
    for iname, idef in topo["inputs"].items():
        idef = idef or {}
        constraints = idef.get("constraints", []) or []
        for c in constraints:
            if isinstance(c, dict) and "in_range" in c:
                lo, hi = c["in_range"][0], c["in_range"][1]
                if hi - lo == 0:
                    add("SCALE-002", WARNING, iname,
                        f"Input '{iname}' has zero-range constraint [{lo}, {hi}]",
                        f"The constraint in_range: [{lo}, {hi}] means this parameter cannot vary.",
                        "Widen the range or remove the constraint if scaling is intended.",
                        "SCALE")

    return sorted(findings, key=lambda f: f.sort_key())


# ─────────────────────────────────────────────────────────────────────────────
# REPORT FORMATTERS
# ─────────────────────────────────────────────────────────────────────────────

def fmt_text(findings: list[Finding], meta: dict, tosca_version: str) -> str:
    lines = []
    sep   = "─" * 72

    lines.append(sep)
    lines.append(f"  TOSCA ARCHITECTURAL AUDIT REPORT")
    lines.append(f"  Template : {meta.get('template_name','—')}  v{meta.get('template_version','—')}")
    lines.append(f"  TOSCA    : {tosca_version}")
    lines.append(f"  Author   : {meta.get('template_author','—')}")
    lines.append(sep)

    counts = {CRITICAL: 0, WARNING: 0, INFO: 0, OK: 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines.append(f"\n  Summary: {counts[CRITICAL]} CRITICAL  "
                 f"{counts[WARNING]} WARNING  {counts[INFO]} INFO\n")

    if not findings:
        lines.append("  ✅  No issues detected.\n")
        return "\n".join(lines)

    current_cat = None
    for f in findings:
        if f.category != current_cat:
            current_cat = f.category
            lines.append(f"\n{'━' * 72}")
            lines.append(f"  [{f.category}]")
            lines.append(f"{'━' * 72}")

        icon = SEV_EMOJI[f.severity]
        lines.append(f"\n  {icon} [{f.severity:<8}] {f.rule_id}  ·  {f.target}")
        lines.append(f"     {f.title}")
        # Word-wrap detail
        detail_words = f.detail.split()
        line_buf, line_len = "     ", 5
        for w in detail_words:
            if line_len + len(w) + 1 > 72:
                lines.append(line_buf)
                line_buf, line_len = "     " + w, 5 + len(w)
            else:
                line_buf += (" " if line_len > 5 else "") + w
                line_len += len(w) + 1
        if line_buf.strip():
            lines.append(line_buf)
        if f.suggestion:
            lines.append(f"     → {f.suggestion}")

    lines.append(f"\n{sep}")
    crit_count = counts[CRITICAL]
    if crit_count == 0:
        lines.append("  ✅  Audit passed — no CRITICAL findings.  Exit code: 0")
    else:
        lines.append(f"  🔴  Audit FAILED — {crit_count} CRITICAL finding(s).  Exit code: 1")
    lines.append(sep + "\n")
    return "\n".join(lines)


def fmt_json(findings: list[Finding], meta: dict, tosca_version: str) -> str:
    counts = {CRITICAL: 0, WARNING: 0, INFO: 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    return json.dumps({
        "template":    meta.get("template_name", ""),
        "version":     meta.get("template_version", ""),
        "tosca":       tosca_version,
        "summary":     counts,
        "passed":      counts[CRITICAL] == 0,
        "findings": [
            {"rule_id":    f.rule_id,
             "severity":   f.severity,
             "category":   f.category,
             "target":     f.target,
             "title":      f.title,
             "detail":     f.detail,
             "suggestion": f.suggestion}
            for f in findings
        ]
    }, indent=2, ensure_ascii=False)


def fmt_html(findings: list[Finding], meta: dict, tosca_version: str) -> str:
    title    = meta.get("template_name", "TOSCA Audit")
    version  = meta.get("template_version", "")
    author   = meta.get("template_author", "")
    created  = meta.get("created", "")
    updated  = meta.get("last_updated", created)

    counts = {CRITICAL: 0, WARNING: 0, INFO: 0, OK: 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    passed = counts[CRITICAL] == 0

    # Group by category
    by_cat: dict[str, list[Finding]] = {}
    for f in findings:
        by_cat.setdefault(f.category, []).append(f)

    cat_labels = {
        "ARCH":   "Architecture",
        "MEM":    "Memory",
        "ACCEL":  "Accelerators",
        "ORCH":   "Orchestration",
        "REDUND": "Redundancy",
        "SCALE":  "Scaling",
        "CPU":    "CPU / Frequency",
        "COMPAT": "Compatibility",
    }

    # ── Finding cards ──
    cards_html = ""
    for cat, cat_findings in by_cat.items():
        cat_label = cat_labels.get(cat, cat)
        cards_html += f"""
<div class="cat-section">
  <div class="cat-header">
    <span class="cat-icon">{_cat_icon(cat)}</span>
    <span class="cat-title">{html_mod.escape(cat_label)}</span>
    <span class="cat-count">{len(cat_findings)}</span>
  </div>"""
        for f in cat_findings:
            scolor = SEV_COLOR[f.severity]
            sbg    = SEV_BG[f.severity]
            sborder= SEV_BORDER[f.severity]
            icon   = SEV_EMOJI[f.severity]
            cards_html += f"""
  <div class="finding-card" style="background:{sbg};border-left:4px solid {scolor};border-top:1px solid {sborder};border-right:1px solid {sborder};border-bottom:1px solid {sborder};">
    <div class="finding-header">
      <span class="finding-sev" style="background:{scolor}">{html_mod.escape(f.severity)}</span>
      <span class="finding-rule">{html_mod.escape(f.rule_id)}</span>
      <span class="finding-target">{html_mod.escape(f.target)}</span>
    </div>
    <div class="finding-title">{html_mod.escape(f.title)}</div>
    <div class="finding-detail">{html_mod.escape(f.detail)}</div>
    {f'<div class="finding-suggestion"><span class="sug-label">→ Suggestion</span> {html_mod.escape(f.suggestion)}</div>' if f.suggestion else ""}
  </div>"""
        cards_html += "</div>"

    if not findings:
        cards_html = '<div class="no-issues">✅ No issues detected — topology looks clean.</div>'

    # ── Summary pills ──
    def pill(label, count, color):
        return (f'<div class="summary-pill" style="border-color:{color}">'
                f'<span class="pill-count" style="color:{color}">{count}</span>'
                f'<span class="pill-label">{label}</span></div>')

    pills_html = (pill("Critical", counts[CRITICAL], SEV_COLOR[CRITICAL]) +
                  pill("Warning",  counts[WARNING],  SEV_COLOR[WARNING]) +
                  pill("Info",     counts[INFO],      SEV_COLOR[INFO]))

    banner_bg    = "#0a1628" if passed else "#1a0808"
    banner_accent= "#22d3ee" if passed else "#ef4444"
    status_text  = "Audit passed — no critical findings" if passed else f"Audit failed — {counts[CRITICAL]} critical finding(s)"
    status_icon  = "✅" if passed else "🔴"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{html_mod.escape(title)} — TOSCA Audit</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Syne:wght@700;800&family=DM+Sans:wght@300;400;500&display=swap');
*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'DM Sans',sans-serif;font-size:14px;line-height:1.7;color:#334155;background:#f0f7ff;min-height:100vh}}

.page-header{{background:linear-gradient(135deg,{banner_bg} 0%,#0f2244 60%,#0d4f5c 100%);padding:2.5rem 2.5rem 2rem;position:relative;overflow:hidden}}
.page-header::before{{content:'';position:absolute;inset:0;background:radial-gradient(ellipse 70% 50% at 80% -10%,rgba(34,211,238,.15) 0%,transparent 70%);pointer-events:none}}
.header-inner{{position:relative;max-width:1000px;margin:0 auto}}
.header-badge{{display:inline-flex;align-items:center;gap:6px;background:rgba(34,211,238,.15);border:1px solid rgba(34,211,238,.3);color:#22d3ee;border-radius:999px;font-family:'DM Mono',monospace;font-size:11px;padding:3px 12px;margin-bottom:12px}}
.page-title{{font-family:'Syne',sans-serif;font-weight:800;font-size:clamp(1.4rem,3.5vw,2.2rem);color:#e2e8f0;margin-bottom:6px}}
.page-subtitle{{font-size:13px;color:rgba(255,255,255,.5);margin-bottom:20px}}
.status-banner{{display:inline-flex;align-items:center;gap:10px;padding:8px 18px;border-radius:8px;border:1px solid {banner_accent};background:rgba(255,255,255,.05);font-size:13px;font-weight:500;color:{banner_accent}}}
.meta-strip{{display:flex;flex-wrap:wrap;gap:20px;margin-top:18px;padding-top:16px;border-top:1px solid rgba(255,255,255,.08)}}
.meta-item{{display:flex;flex-direction:column;gap:1px}}
.meta-label{{font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:rgba(255,255,255,.35)}}
.meta-value{{font-family:'DM Mono',monospace;font-size:11px;color:#22d3ee}}

.page-body{{max-width:1000px;margin:0 auto;padding:2rem 2rem 4rem}}

.summary-row{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:2rem}}
.summary-pill{{display:flex;flex-direction:column;align-items:center;background:#fff;border:1px solid;border-radius:12px;padding:12px 20px;min-width:110px;box-shadow:0 1px 3px rgba(10,22,40,.07)}}
.pill-count{{font-family:'Syne',sans-serif;font-size:2rem;font-weight:800;line-height:1}}
.pill-label{{font-size:11px;color:#94a3b8;margin-top:2px;text-transform:uppercase;letter-spacing:.06em}}

.cat-section{{margin-bottom:2rem}}
.cat-header{{display:flex;align-items:center;gap:10px;margin-bottom:12px;padding-bottom:8px;border-bottom:2px solid #dbeafe}}
.cat-icon{{font-size:18px}}
.cat-title{{font-family:'Syne',sans-serif;font-size:14px;font-weight:700;color:#1e3a8a;letter-spacing:.04em;text-transform:uppercase}}
.cat-count{{margin-left:auto;background:#dbeafe;color:#1e3a8a;font-family:'DM Mono',monospace;font-size:11px;padding:2px 8px;border-radius:999px}}

.finding-card{{border-radius:0 10px 10px 0;padding:14px 16px;margin-bottom:10px}}
.finding-header{{display:flex;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap}}
.finding-sev{{font-size:10px;font-weight:600;padding:2px 8px;border-radius:999px;color:#fff;font-family:'DM Mono',monospace;letter-spacing:.05em}}
.finding-rule{{font-family:'DM Mono',monospace;font-size:11px;color:#475569}}
.finding-target{{font-family:'DM Mono',monospace;font-size:11px;color:#0e7490;margin-left:auto}}
.finding-title{{font-size:13px;font-weight:500;color:#1e293b;margin-bottom:4px}}
.finding-detail{{font-size:12px;color:#475569;line-height:1.6;margin-bottom:6px}}
.finding-suggestion{{font-size:12px;color:#065f46;background:rgba(6,95,70,.06);padding:6px 10px;border-radius:6px;border-left:3px solid #059669}}
.sug-label{{font-weight:500;margin-right:4px}}

.no-issues{{background:#f0fdf4;border:1px solid #86efac;border-radius:12px;padding:2rem;text-align:center;font-size:15px;color:#065f46;font-weight:500}}

.page-footer{{background:#0a1628;color:rgba(255,255,255,.3);font-size:11px;font-family:'DM Mono',monospace;padding:1rem 2rem;text-align:center}}

@media(max-width:640px){{.page-header,.page-body{{padding:1.2rem 1rem}}}}
</style>
</head>
<body>
<header class="page-header">
  <div class="header-inner">
    <div class="header-badge">TOSCA Architectural Audit</div>
    <h1 class="page-title">{html_mod.escape(title)}</h1>
    <p class="page-subtitle">Automated analysis of architectural weaknesses, risks and misconfigurations</p>
    <div class="status-banner">{status_icon} {html_mod.escape(status_text)}</div>
    <div class="meta-strip">
      <div class="meta-item"><span class="meta-label">Version</span><span class="meta-value">{html_mod.escape(version)}</span></div>
      <div class="meta-item"><span class="meta-label">TOSCA</span><span class="meta-value">{html_mod.escape(tosca_version)}</span></div>
      <div class="meta-item"><span class="meta-label">Author</span><span class="meta-value">{html_mod.escape(author)}</span></div>
      <div class="meta-item"><span class="meta-label">Created</span><span class="meta-value">{html_mod.escape(created)}</span></div>
      <div class="meta-item"><span class="meta-label">Updated</span><span class="meta-value">{html_mod.escape(updated)}</span></div>
    </div>
  </div>
</header>
<main class="page-body">
  <div class="summary-row">{pills_html}</div>
  {cards_html}
</main>
<footer class="page-footer">Generated by tosca_audit.py &nbsp;·&nbsp; TOSCA Simple YAML 1.3</footer>
</body>
</html>"""


def _cat_icon(cat: str) -> str:
    return {"ARCH":"🏗️","MEM":"💾","ACCEL":"⚡","ORCH":"🌐",
            "REDUND":"🔁","SCALE":"📐","CPU":"🔧","COMPAT":"🔗"}.get(cat, "📋")


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="TOSCA architectural audit — detects weaknesses and risks.")
    parser.add_argument("input",  help="Input TOSCA YAML file")
    parser.add_argument("--format", choices=["text","html","json"], default="text",
                        help="Output format (default: text)")
    parser.add_argument("--output", default=None,
                        help="Output file (default: stdout for text/json, <stem>_audit.html for html)")
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: file not found: {input_path}", file=sys.stderr)
        sys.exit(2)

    try:
        tosca_data = yaml.safe_load(input_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        print(f"YAML parse error: {exc}", file=sys.stderr)
        sys.exit(2)

    if not isinstance(tosca_data, dict):
        print("Error: YAML root must be a mapping.", file=sys.stderr)
        sys.exit(2)

    topo     = parse_topology(tosca_data)
    findings = audit(topo)
    meta     = topo["meta"]
    tosca_v  = topo["tosca_version"]

    if args.format == "text":
        report = fmt_text(findings, meta, tosca_v)
    elif args.format == "json":
        report = fmt_json(findings, meta, tosca_v)
    else:
        report = fmt_html(findings, meta, tosca_v)

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"✓  Audit written to: {args.output}")
    elif args.format == "html" and not args.output:
        out = input_path.with_name(input_path.stem + "_audit.html")
        out.write_text(report, encoding="utf-8")

        print(f"✓  Audit written to: {out}")
    else:
        print(report)

    # Exit code for CI/CD
    critical_count = sum(1 for f in findings if f.severity == CRITICAL)
    sys.exit(1 if critical_count > 0 else 0)


if __name__ == "__main__":
    main()
