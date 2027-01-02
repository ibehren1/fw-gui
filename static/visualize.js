// Visualize page: draws the selected config four ways.
//
// Markup contract (templates/visualize.html):
//   <script type="application/json" id="viz-model">  model from
//       package/visualize_functions.build_model()
//   #viz-root with data-url-* attributes: links into the edit pages
//   .viz-tabs [data-view]      flow | map | zones | sankey
//   [data-fam]                 ipv4 | ipv6 buttons
//   #viz-anim                  animate-packets checkbox
//   #viz-download, #viz-print  export buttons
//   #viz-stage, #viz-legend, #viz-panel, #viz-cap
//   #viz-hits, #viz-hits-status  Graylog log hits window and its status
//       (only when Graylog is set up); data-url-hits on #viz-root
//
// The URL hash keeps the view and family (#flow-ipv4) so a reload or a
// shared link opens the same picture. Everything is drawn with plain SVG
// using the theme tokens, so Dark and Light both work.
(function () {
    "use strict";

    const root = document.getElementById("viz-root");
    const modelEl = document.getElementById("viz-model");
    if (!root || !modelEl) {
        return;
    }
    const MODEL = JSON.parse(modelEl.textContent);
    const URLS = {
        chain: root.dataset.urlChain,
        filter: root.dataset.urlFilter,
        group: root.dataset.urlGroup,
        iface: root.dataset.urlInterface,
        flowtable: root.dataset.urlFlowtable,
    };

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------
    const NS = "http://www.w3.org/2000/svg";
    function S(tag, attrs, parent) {
        const e = document.createElementNS(NS, tag);
        for (const k in attrs) {
            if (attrs[k] !== null && attrs[k] !== undefined) {
                e.setAttribute(k, attrs[k]);
            }
        }
        if (parent) {
            parent.appendChild(e);
        }
        return e;
    }
    function T(parent, x, y, str, cls, extra) {
        const e = S("text", Object.assign({ x: x, y: y, class: cls || "" }, extra || {}), parent);
        e.textContent = str;
        return e;
    }
    const trunc = (s, n) => (s.length > n ? s.slice(0, Math.max(1, n - 1)) + "…" : s);
    const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const act = a => `<span class="act act-${esc(a)}">${esc(a || "?")}</span>`;
    const avg = arr => (arr.length ? arr.reduce((s, v) => s + v, 0) / arr.length : 1e9);

    // Graylog log hits (package/graylog_logs.visualize_hits), fetched on
    // demand from data-url-hits. null = overlay off. Only rules and default
    // actions with logging on have a count; everything else is left out.
    let HITS = null;
    const fmtHits = n => (n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M" : n >= 1e3 ? (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + "k" : String(n));
    const famHits = famKey => (HITS ? HITS.families[famKey] : null);
    // Hits of one element ("chain" | "filter", chain name or hook, rule n or
    // "default"), or null when it is not logged.
    function hitsOf(famKey, kind, name, n) {
        const h = famHits(famKey);
        if (!h) {
            return null;
        }
        const v = h.rules[`${kind}:${name}:${n}`];
        return v === undefined ? null : v;
    }
    // Sum over a chain's / filter's logged elements, or null if none is logged.
    function hitsTotal(famKey, kind, name) {
        const h = famHits(famKey);
        if (!h) {
            return null;
        }
        const pre = `${kind}:${name}:`;
        let total = null;
        Object.keys(h.rules).forEach(k => {
            if (k.startsWith(pre)) {
                total = (total || 0) + h.rules[k];
            }
        });
        return total;
    }
    const isShared = (famKey, kind, name, n) => {
        const h = famHits(famKey);
        return !!h && h.shared.includes(`${kind}:${name}:${n}`);
    };
    const hitsText = v => `${fmtHits(v)} hit${v === 1 ? "" : "s"}`;

    const TYPE_LABEL = { public_wan: "Public WAN", private_wan: "Private WAN", lan: "LAN", dmz: "DMZ", custom: "Custom" };
    function ifColor(i) {
        if (!i || !i.type) {
            return "var(--muted)";
        }
        if (i.type === "custom") {
            return `var(--if-c-${i.type_color || "blue"})`;
        }
        return `var(--if-${i.type})`;
    }
    function ifLabel(i) {
        if (!i || !i.type) {
            return i && i.known === false ? "not in Interfaces" : "untyped";
        }
        return i.type === "custom" ? (i.type_label || "Custom") : TYPE_LABEL[i.type] || i.type;
    }
    const gid = (store, type, name) => `group:${store}:${type}:${name}`;
    const ifaceText = e => (e.kind === "group" ? (e.negate ? "!@" : "@") + e.value : e.value);
    function hint(r) {
        const p = [];
        if (r.iif) {
            p.push("in " + ifaceText(r.iif));
        }
        if (r.oif) {
            p.push("out " + ifaceText(r.oif));
        }
        if (r.states && r.states.length) {
            p.push(r.states.join("/"));
        }
        if (r.protocol && r.protocol !== "all") {
            p.push(r.protocol);
        }
        if (r.dport) {
            p.push(r.dport.kind === "group" ? "@" + r.dport.value : r.dport.value);
        }
        return p.join(" ");
    }
    function ruleLabel(r) {
        if (r.description) {
            return r.description;
        }
        const h = hint(r);
        return h || `rule ${r.n}`;
    }
    const endpointText = e => (e ? (e.kind === "group" ? "@" + e.value : e.value) : "any");

    // ------------------------------------------------------------------
    // Graph: one node per interface, hook, filter rule, chain, chain rule,
    // group and flowtable; edges bound / jump / offload / uses / contain.
    // ------------------------------------------------------------------
    // Interface type filter. One key per type: the built-in types, one per
    // custom label, and "none" for interfaces without a type.
    const typeKey = i => (!i || !i.type ? "none" : i.type === "custom" ? "custom:" + (i.type_label || "Custom") : i.type);
    const TYPE_ORDER = ["public_wan", "private_wan", "lan", "dmz"];

    // The family's rules seen from one interface type: only its interfaces,
    // the filter rules bound to them (and rules bound to no interface), the
    // chains those jump to, the groups those chains use, and the flowtables
    // that include one of the interfaces. Everything else, orphans included,
    // is out of scope. tk null: everything.
    function scope(famKey, tk) {
        const F0 = MODEL.families[famKey];
        if (!tk) {
            return { F: F0, ifaces: MODEL.interfaces, fts: MODEL.flowtables };
        }
        const ifaces = MODEL.interfaces.filter(i => typeKey(i) === tk);
        const names = new Set(ifaces.map(i => i.name));
        const fts = MODEL.flowtables.filter(ft => ft.interfaces.some(n => names.has(n)));
        const ftNames = new Set(fts.map(ft => ft.name));
        const filters = F0.filters
            .map(f => Object.assign({}, f, {
                rules: f.rules.filter(r => (r.action === "offload" ? ftNames.has(r.target) : !r.interface || names.has(r.interface))),
            }))
            .filter(f => f.rules.length);
        const jumped = new Set();
        filters.forEach(f => f.rules.forEach(r => {
            if (r.action === "jump") {
                jumped.add(r.target);
            }
        }));
        const chains = F0.chains.filter(c => jumped.has(c.name));
        const used = new Set();
        chains.forEach(c => c.rules.forEach(r => [r.src, r.dst, r.sport, r.dport, r.iif, r.oif].forEach(x => {
            if (x && x.kind === "group") {
                used.add(`${x.store}|${x.group_type}|${x.value}`);
            }
        })));
        const groups = F0.groups.filter(g => used.has(`${g.store}|${g.type}|${g.name}`));
        const zones = Object.assign({}, F0.zones, { sources: F0.zones.sources.filter(n => names.has(n)) });
        return {
            F: Object.assign({}, F0, { filters: filters, chains: chains, groups: groups, zones: zones, empty: !filters.length }),
            ifaces: ifaces,
            fts: fts,
        };
    }

    function build(famKey, tk) {
        const sc = scope(famKey, tk);
        const F = sc.F;
        const nodes = {};
        const edges = [];
        const add = (id, kind, label, info) => (nodes[id] = { id: id, kind: kind, label: label, info: info });
        sc.ifaces.forEach(i => add("if:" + i.name, "if", i.name, i));
        // A flowtable belongs to the families that offload to it; one nothing
        // offloads to is shown (as unused) under IPv4 only.
        sc.fts.forEach(ft => {
            const here = ft.offloaded_by.some(o => o.startsWith(famKey + " "));
            if (here || (!ft.offloaded_by.length && famKey === "ipv4" && !tk)) {
                add("ft:" + ft.name, "ft", ft.name, ft).orphan = !ft.offloaded_by.length;
            }
        });
        F.groups.forEach(g => {
            const n = add(gid(g.store, g.type, g.name), "group", g.name, g);
            n.orphan = g.orphan;
        });
        F.filters.forEach(f => {
            add("hook:" + f.hook, "hook", f.hook, f);
            f.rules.forEach(r => {
                const id = `rule:${f.hook}:${r.n}`;
                add(id, "rule", `${f.hook} ${r.n}`, Object.assign({ hook: f.hook }, r));
                edges.push({ a: "hook:" + f.hook, b: id, k: "contain" });
                if (r.interface) {
                    edges.push({ a: "if:" + r.interface, b: id, k: "bound", dis: r.disabled });
                }
                if (r.action === "jump" && r.target) {
                    edges.push({ a: id, b: "chain:" + r.target, k: "jump", dis: r.disabled });
                } else if (r.action === "offload" && r.target) {
                    edges.push({ a: id, b: "ft:" + r.target, k: "offload", dis: r.disabled });
                }
            });
        });
        F.chains.forEach(c => {
            const n = add("chain:" + c.name, "chain", c.name, c);
            n.orphan = c.orphan;
            c.rules.forEach(r => {
                const id = `crule:${c.name}:${r.n}`;
                add(id, "crule", `${c.name} ${r.n}`, Object.assign({ chain: c.name }, r));
                edges.push({ a: "chain:" + c.name, b: id, k: "contain" });
                [r.src, r.dst, r.sport, r.dport, r.iif, r.oif].forEach(x => {
                    if (x && x.kind === "group") {
                        edges.push({ a: id, b: gid(x.store, x.group_type, x.value), k: "uses", dis: r.disabled });
                    }
                });
            });
        });
        // Anything referenced but not defined gets a placeholder, drawn as missing.
        edges.forEach(e => {
            if (nodes[e.b]) {
                return;
            }
            const parts = e.b.split(":");
            const name = parts[parts.length - 1];
            if (parts[0] === "chain") {
                add(e.b, "chain", name, { name: name, rules: [], default: "", jumped_by: [], missing: true });
            } else if (parts[0] === "ft") {
                add(e.b, "ft", name, { name: name, interfaces: [], offloaded_by: [], missing: true });
            } else if (parts[0] === "group") {
                add(e.b, "group", name, { name: name, store: parts[1], type: parts[2], values: [], used_by: [], missing: true });
            }
            nodes[e.b].missing = true;
        });
        edges.forEach(e => {
            if (!nodes[e.a] && e.a.startsWith("if:")) {
                add(e.a, "if", e.a.slice(3), { name: e.a.slice(3), known: false, type: "" });
            }
        });
        return { fam: famKey, F: F, nodes: nodes, edges: edges };
    }

    // Upstream + downstream closure: everything a node feeds or is fed by.
    function related(edges, id) {
        const out = new Set([id]);
        [true, false].forEach(down => {
            const seen = new Set([id]);
            const st = [id];
            while (st.length) {
                const c = st.pop();
                edges.forEach(e => {
                    const f = down ? e.a : e.b;
                    const t = down ? e.b : e.a;
                    if (f === c && !seen.has(t)) {
                        seen.add(t);
                        out.add(t);
                        st.push(t);
                    }
                });
            }
        });
        return out;
    }

    function badge(parent, x, y, action, w) {
        const g = S("g", { class: "badge b-" + (action || "none") }, parent);
        S("rect", { x: x, y: y - 8, width: w || 50, height: 15, rx: 3 }, g);
        T(g, x + (w || 50) / 2, y + 3, (action || "?").toUpperCase(), "", { "text-anchor": "middle" });
        return g;
    }
    function curve(x1, y1, x2, y2) {
        const dx = Math.max(30, (x2 - x1) / 2);
        return `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`;
    }
    function newSvg(w, h) {
        const svg = S("svg", { class: "viz", viewBox: `0 0 ${w} ${h}`, width: w, height: h, role: "img" });
        const defs = S("defs", {}, svg);
        [["jump", "--accent"], ["bound", "--muted"], ["uses", "--ref"], ["offload", "--info"], ["ft", "--info"]].forEach(kv => {
            const m = S("marker", { id: "viz-ar-" + kv[0], viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, defs);
            S("path", { d: "M0,0 L10,5 L0,10 z", style: `fill: var(${kv[1]})` }, m);
        });
        return svg;
    }

    // Hover = trace; click = details. Works for any view that tags elements
    // with data-node and edges with data-a / data-b.
    function wireHighlight(svg, edges, oneHop) {
        const els = Array.from(svg.querySelectorAll("[data-node]"));
        const lines = Array.from(svg.querySelectorAll("[data-a]"));
        function on(id) {
            let set;
            if (oneHop) {
                set = new Set([id]);
                edges.forEach(e => {
                    if (e.a === id) {
                        set.add(e.b);
                    }
                    if (e.b === id) {
                        set.add(e.a);
                    }
                });
            } else {
                set = related(edges, id);
            }
            els.forEach(e => e.classList.toggle("dim", !set.has(e.dataset.node)));
            lines.forEach(l => {
                const hot = set.has(l.dataset.a) && set.has(l.dataset.b) && (!oneHop || l.dataset.a === id || l.dataset.b === id);
                l.classList.toggle("dim", !hot);
                l.classList.toggle("hot", hot);
            });
        }
        function off() {
            els.concat(lines).forEach(e => e.classList.remove("dim", "hot"));
        }
        els.forEach(e => {
            e.addEventListener("mouseenter", () => on(e.dataset.node));
            e.addEventListener("mouseleave", off);
            e.addEventListener("click", ev => {
                ev.stopPropagation();
                els.forEach(x => x.classList.remove("sel"));
                e.classList.add("sel");
                showPanel(e.dataset.node);
            });
        });
    }

    // ------------------------------------------------------------------
    // A. Packet flow, mirrored around the interfaces:
    //   outbound groups | outbound chains | outbound rules | INTERFACES |
    //   inbound rules | inbound chains | inbound groups
    // A rule is outbound when it matches an outbound interface, or sits on
    // the output hook; everything else (inbound, no interface, offload) is
    // inbound. Without outbound rules the left half is left out. A chain or
    // group used from both sides is drawn on both; both copies light up.
    // ------------------------------------------------------------------
    function viewFlow(m) {
        const W = { if: 150, hook: 250, chain: 280, grp: 170 };
        const HH = 30, RH = 22, PAD = 6, GAP = 22, CG = 46;
        const pos = {};
        const HOOK_SUB = { forward: "routed through the router", input: "to the router itself", output: "from the router itself" };
        const sideOf = (f, r) => (f.hook === "output" || (r && r.direction === "outbound") ? "L" : "R");
        const hasL = m.F.filters.some(f => f.rules.some(r => sideOf(f, r) === "L"));
        const isFolded = (side, id) => folded.has(`${m.fam}|${side}|${id}`);
        const K = (side, id) => side + "|" + id;

        // Hook boxes per side.
        const boxes = { L: [], R: [] };
        m.F.filters.forEach(f => {
            const L = f.rules.filter(r => sideOf(f, r) === "L");
            const R = f.rules.filter(r => sideOf(f, r) === "R");
            const leftHome = hasL && f.hook === "output";
            if (R.length || (!L.length && !leftHome)) {
                boxes.R.push({ f: f, rules: R });
            }
            if (hasL && (L.length || (!R.length && leftHome))) {
                boxes.L.push({ f: f, rules: L });
            }
        });

        // Columns, outermost left to outermost right.
        const cols = hasL ? ["grpL", "chainL", "hookL", "if", "hookR", "chainR", "grpR"] : ["if", "hookR", "chainR", "grpR"];
        const X = {};
        let cx = 16;
        cols.forEach(c => {
            X[c] = cx;
            cx += W[c.replace(/[LR]$/, "")] + CG;
        });
        const width = cx - CG + 16;

        // Chains (and, on the right, flowtables) per side, in first-use order.
        const order = { L: [], R: [] };
        ["L", "R"].forEach(side => boxes[side].forEach(b => b.rules.forEach(r => {
            const id = r.action === "jump" ? "chain:" + r.target : r.action === "offload" ? "ft:" + r.target : null;
            if (id && m.nodes[id] && !order[side].includes(id)) {
                order[side].push(id);
            }
        })));
        Object.values(m.nodes).forEach(n => {
            if ((n.kind === "chain" || n.kind === "ft") && !order.L.includes(n.id) && !order.R.includes(n.id)) {
                order.R.push(n.id); // orphans and unused flowtables
            }
        });
        order.R.sort((a, b) => (a.startsWith("ft:") ? 0 : 1) - (b.startsWith("ft:") ? 0 : 1));
        // Every filter and chain column is centred against the tallest, so a
        // short column does not hang at the top beside a long one.
        // Interfaces and groups line up with what they connect to.
        const TOP = 24;
        const boxH = (side, b) => (isFolded(side, "hook:" + b.f.hook) ? HH : HH + (b.rules.length + 1) * RH + PAD);
        const chainH = (side, id) => {
            const n = m.nodes[id];
            const rows = n.kind === "ft" ? 1 : n.info.rules.length + 1;
            return isFolded(side, id) && !n.missing ? HH : HH + rows * RH + PAD;
        };
        const stack = hs => (hs.length ? hs.reduce((a, b) => a + b, 0) + GAP * (hs.length - 1) : 0);
        const colH = {
            hookL: stack(boxes.L.map(b => boxH("L", b))), hookR: stack(boxes.R.map(b => boxH("R", b))),
            chainL: stack(order.L.map(id => chainH("L", id))), chainR: stack(order.R.map(id => chainH("R", id))),
        };
        const tallest = Math.max(colH.hookL, colH.hookR, colH.chainL, colH.chainR);
        const startY = c => TOP + Math.round((tallest - colH[c]) / 2);

        // Hook boxes and their rule rows.
        const hookBottom = {};
        ["L", "R"].forEach(side => {
            let y = startY("hook" + side);
            boxes[side].forEach(b => {
                const id = "hook:" + b.f.hook, key = K(side, id), fold = isFolded(side, id);
                const h = fold ? HH : HH + (b.rules.length + 1) * RH + PAD;
                const x = X["hook" + side];
                pos[key] = { x: x, y: y, w: W.hook, h: h, fold: fold, side: side };
                b.rules.forEach((r, i) => {
                    const ry = y + HH + i * RH;
                    pos[K(side, `rule:${b.f.hook}:${r.n}`)] = fold
                        ? { x: x, y: y, w: W.hook, h: 0, cy: y + HH / 2 }
                        : { x: x, y: ry, w: W.hook, h: RH, cy: ry + RH / 2 };
                });
                y += h + GAP;
            });
            hookBottom[side] = y;
        });

        const chainBottom = {};
        ["L", "R"].forEach(side => {
            let y = startY("chain" + side);
            order[side].forEach(id => {
                const n = m.nodes[id];
                const rows = n.kind === "ft" ? 1 : n.info.rules.length + 1;
                const fold = isFolded(side, id) && !n.missing;
                const h = fold ? HH : HH + rows * RH + PAD;
                const x = X["chain" + side];
                pos[K(side, id)] = { x: x, y: y, w: W.chain, h: h, cy: y + HH / 2, fold: fold, side: side };
                if (n.kind === "chain") {
                    n.info.rules.forEach((r, i) => {
                        const ry = y + HH + i * RH;
                        pos[K(side, `crule:${n.label}:${r.n}`)] = fold
                            ? { x: x, y: y, w: W.chain, h: 0, cy: y + HH / 2 }
                            : { x: x, y: ry, w: W.chain, h: RH, cy: ry + RH / 2 };
                    });
                }
                y += h + GAP;
            });
            chainBottom[side] = y;
        });

        // Which side each drawn edge lives on: rule edges by the rule's side,
        // group uses by every side its chain is drawn on.
        const ruleSide = {};
        ["L", "R"].forEach(side => boxes[side].forEach(b => b.rules.forEach(r => (ruleSide[`rule:${b.f.hook}:${r.n}`] = side))));
        const drawn = []; // {e, side}
        m.edges.forEach(e => {
            if (e.k === "contain") {
                return;
            }
            if (e.k === "bound" || e.k === "jump" || e.k === "offload") {
                const rid = e.k === "bound" ? e.b : e.a;
                if (ruleSide[rid]) {
                    drawn.push({ e: e, side: ruleSide[rid] });
                }
            } else if (e.k === "uses") {
                const chainId = "chain:" + m.nodes[e.a].info.chain;
                ["L", "R"].forEach(side => {
                    if (pos[K(side, chainId)]) {
                        drawn.push({ e: e, side: side });
                    }
                });
            }
        });

        // Groups per side, level with the rows that use them; unused ones on
        // the right.
        function place(ids, x, w, h, want) {
            const items = ids.map(id => ({ id: id, y: want(id) })).sort((a, b) => a.y - b.y);
            let last = 14;
            items.forEach(it => {
                const ty = it.y > 1e8 ? last + 10 : it.y - h / 2;
                it.y = Math.max(ty, last + 10);
                last = it.y + h;
                pos[it.id] = { x: x, y: it.y, w: w, h: h, cy: it.y + h / 2 };
            });
            return last;
        }
        const avg = arr => (arr.length ? arr.reduce((s, v) => s + v, 0) / arr.length : 1e9);
        const grpIds = Object.values(m.nodes).filter(n => n.kind === "group").map(n => n.id);
        const grpBottom = {};
        ["L", "R"].forEach(side => {
            if (!X["grp" + side]) {
                grpBottom[side] = 0;
                return;
            }
            const here = grpIds.filter(id => drawn.some(d => d.side === side && d.e.b === id) || (side === "R" && !drawn.some(d => d.e.b === id)));
            grpBottom[side] = place(here.map(id => K(side, id)), X["grp" + side], W.grp, 44,
                key => avg(drawn.filter(d => d.side === side && K(side, d.e.b) === key && pos[K(side, d.e.a)]).map(d => pos[K(side, d.e.a)].cy)));
        });
        const ifIds = Object.values(m.nodes).filter(n => n.kind === "if").map(n => n.id);
        const ifBottom = place(ifIds, X.if, W.if, 46,
            id => avg(drawn.filter(d => d.e.a === id && pos[K(d.side, d.e.b)]).map(d => pos[K(d.side, d.e.b)].cy)));

        const height = Math.max(hookBottom.L || 0, hookBottom.R, chainBottom.L || 0, chainBottom.R, ifBottom + 20, grpBottom.L + 20, grpBottom.R + 20, 200);
        const svg = newSvg(width, height);
        const gE = S("g", {}, svg);
        const gN = S("g", {}, svg);
        const gD = S("g", { class: "dots" }, svg);

        const TITLES = { grpL: "Groups", chainL: "Chains", hookL: "Outbound rules", if: "Interfaces", hookR: hasL ? "Inbound rules" : "Filters (hooks)", chainR: "Chains", grpR: "Groups" };
        cols.forEach(c => T(gN, X[c], 12, TITLES[c].toUpperCase(), "muted small"));

        // Curves that leave a box sideways toward its neighbour column.
        const curveR = (x1, y1, x2, y2) => {
            const dx = Math.max(30, (x2 - x1) / 2);
            return `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`;
        };
        const curveL = (x1, y1, x2, y2) => {
            const dx = Math.max(30, (x1 - x2) / 2);
            return `M${x1},${y1} C${x1 - dx},${y1} ${x2 + dx},${y2} ${x2},${y2}`;
        };
        // End points: right side runs left -> right, left side right -> left.
        const ends = (d) => {
            const e = d.e, R = d.side === "R";
            const A = e.k === "bound" ? pos[e.a] : pos[K(d.side, e.a)];
            const B = pos[K(d.side, e.b)];
            if (!A || !B) {
                return null;
            }
            return R ? [A.x + A.w, A.cy, B.x, B.cy] : [A.x, A.cy, B.x + B.w, B.cy];
        };
        drawn.forEach(d => {
            const p = ends(d);
            if (!p) {
                return;
            }
            const path = (d.side === "R" ? curveR : curveL).apply(null, p);
            S("path", { d: path, class: `e e-${d.e.k}${d.e.dis ? " e-dis" : ""}`, "data-a": d.e.a, "data-b": d.e.b, "marker-end": d.e.k === "bound" ? null : `url(#viz-ar-${d.e.k})` }, gE);
        });

        // Packets start on the interface, run out through the filter rule into
        // its chain (rightward for inbound rules, leftward for outbound), then
        // on into one of the chain's enabled rules -- or its default -- picked
        // at random on every trip; the row they hit flashes. Routes are drawn
        // as hidden paths; startPackets() moves the dots along them.
        const routes = [];
        // Packets end on the row's action badge.
        const rowX = C => C.x + 65;
        ["L", "R"].forEach(side => boxes[side].forEach(b => b.rules.forEach(r => {
            if (r.disabled) {
                return;
            }
            const R = pos[K(side, `rule:${b.f.hook}:${r.n}`)];
            const tgtId = (r.action === "jump" ? "chain:" : "ft:") + r.target;
            const tgt = pos[K(side, tgtId)];
            if (!R || !tgt) {
                return;
            }
            // Across a folded box, packets run along the header's bottom edge.
            const ry = R.h ? R.cy : R.y + HH;
            const right = side === "R";
            const enter = right ? R.x : R.x + R.w, leave = right ? R.x + R.w : R.x;
            const ex = right ? tgt.x : tgt.x + tgt.w; // where the chain is entered
            const toTgt = (right ? curveR(leave, ry, ex, tgt.cy) : curveL(leave, ry, ex, tgt.cy)).replace(/^M[^C]+/, "");
            const from = i => (right ? curveR(i.x + i.w, i.cy, enter, ry) : curveL(i.x, i.cy, enter, ry));
            // Tails from the chain's entry point into each row it can end on.
            const tails = [];
            const n = m.nodes[tgtId];
            if (n && n.kind === "chain" && !tgt.fold && !n.missing) {
                const live = n.info.rules.filter(cr => !cr.disabled).map(cr => ({ key: `crule:${n.label}:${cr.n}`, cy: pos[K(side, `crule:${n.label}:${cr.n}`)].cy }));
                live.push({ key: "default", cy: tgt.y + HH + n.info.rules.length * RH + RH / 2 });
                live.forEach(t => {
                    const bx = rowX(tgt), inX = right ? tgt.x + 18 : tgt.x + tgt.w - 18;
                    const d = right
                        ? `M${ex},${tgt.cy} C${ex + 16},${tgt.cy} ${inX - 4},${t.cy} ${inX + 8},${t.cy} L${bx},${t.cy}`
                        : `M${ex},${tgt.cy} C${ex - 16},${tgt.cy} ${inX + 4},${t.cy} ${inX - 8},${t.cy} L${bx},${t.cy}`;
                    tails.push({ d: d, row: t.key === "default" ? `${side}|default|${tgtId}` : `${side}|${t.key}` });
                });
            }
            const add = (I, color, fast) => routes.push({ d: from(I) + ` L${leave},${ry} ` + toTgt, color: color, fast: fast, tails: tails });
            if (r.action === "jump" && r.interface && pos["if:" + r.interface]) {
                add(pos["if:" + r.interface], ifColor(m.nodes["if:" + r.interface].info), false);
            } else if (r.action === "offload") {
                const ft = m.nodes["ft:" + r.target];
                (ft ? ft.info.interfaces : []).forEach(i => {
                    if (pos["if:" + i]) {
                        add(pos["if:" + i], "var(--info)", true);
                    }
                });
            }
        })));
        const packetRoutes = routes.slice(0, 80).map(p => {
            const base = S("path", { d: p.d, fill: "none", stroke: "none" }, gD);
            return {
                base: base,
                color: p.color,
                fast: p.fast,
                tails: p.tails.map(t => ({ path: S("path", { d: t.d, fill: "none", stroke: "none" }, gD), row: t.row })),
            };
        });

        const head = (g, P) => (P.fold
            ? S("rect", { x: P.x, y: P.y, width: P.w, height: HH, rx: 4, class: "box-head" }, g)
            : S("path", { d: `M${P.x},${P.y + 4} a4,4 0 0 1 4,-4 h${P.w - 8} a4,4 0 0 1 4,4 v${HH - 4} h${-P.w} z`, class: "box-head" }, g));
        // Up caret folds a box to its header, down caret unfolds it.
        const caret = (g, P, key, label) => {
            const c = S("g", { class: "fold", "data-fold": key, tabindex: 0, role: "button", "aria-expanded": String(!P.fold), "aria-label": `${P.fold ? "Expand" : "Collapse"} ${label}` }, g);
            S("rect", { x: P.x + P.w - 26, y: P.y + 4, width: 22, height: 22, rx: 3, class: "fold-hit" }, c);
            const ccx = P.x + P.w - 15, ccy = P.y + HH / 2;
            S("path", { d: P.fold ? `M${ccx - 5},${ccy - 2.5} L${ccx},${ccy + 2.5} L${ccx + 5},${ccy - 2.5}` : `M${ccx - 5},${ccy + 2.5} L${ccx},${ccy - 2.5} L${ccx + 5},${ccy + 2.5}`, class: "fold-caret" }, c);
        };

        ifIds.forEach(id => {
            const n = m.nodes[id], P = pos[id], i = n.info;
            const g = S("g", { "data-node": id, class: i.known === false ? "missing" : "" }, gN);
            S("rect", { x: P.x, y: P.y, width: P.w, height: P.h, rx: 4, class: "box" }, g);
            S("rect", { x: P.x, y: P.y, width: 5, height: P.h, rx: 2, style: `fill: ${ifColor(i)}` }, g);
            if (hasL) {
                S("rect", { x: P.x + P.w - 5, y: P.y, width: 5, height: P.h, rx: 2, style: `fill: ${ifColor(i)}` }, g);
            }
            T(g, P.x + 14, P.y + 19, trunc(n.label, 12), "mono head");
            T(g, P.x + P.w - (hasL ? 12 : 8), P.y + 19, trunc(ifLabel(i), 12), "small muted", { "text-anchor": "end" });
            T(g, P.x + 14, P.y + 36, trunc(i.description || "", 22), "small muted");
        });

        ["L", "R"].forEach(side => boxes[side].forEach(b => {
            const f = b.f, id = "hook:" + f.hook, P = pos[K(side, id)];
            const g = S("g", { "data-node": id }, gN);
            S("rect", { x: P.x, y: P.y, width: P.w, height: P.h, rx: 4, class: "box" }, g);
            head(g, P);
            T(g, P.x + 10, P.y + 19, f.hook, "head");
            const sub = P.fold ? `${b.rules.length} rule${b.rules.length === 1 ? "" : "s"} · default ${f.default}`
                : hasL && f.hook === "forward" ? `routed through · ${side === "L" ? "outbound" : "inbound"}` : HOOK_SUB[f.hook] || "";
            T(g, P.x + 70, P.y + 19, trunc(sub, 30), "small muted");
            caret(g, P, K(side, id), `${f.hook} ${side === "L" ? "outbound" : ""} filter`);
            if (P.fold) {
                return;
            }
            b.rules.forEach(r => {
                const R = pos[K(side, `rule:${f.hook}:${r.n}`)];
                const rg = S("g", { "data-node": `rule:${f.hook}:${r.n}`, class: r.disabled ? "disabled" : "" }, gN);
                S("rect", { x: R.x + 1, y: R.y, width: R.w - 2, height: RH, class: "row-hit" }, rg);
                T(rg, R.x + 10, R.cy + 4, String(r.n), "mono muted");
                badge(rg, R.x + 38, R.cy, r.action, 54);
                T(rg, R.x + 100, R.cy + 4, trunc(r.target || "", 14), "mono");
                const where = r.disabled ? "disabled" : r.interface ? `${r.direction === "outbound" ? "out" : "in"} ${r.interface}` : "any";
                const hv = hitsOf(m.fam, "filter", f.hook, r.n);
                T(rg, R.x + R.w - 10, R.cy + 4, hv === null ? trunc(where, 14) : hitsText(hv), hv === null ? "small muted" : "small hits" + (hv ? "" : " zero"), { "text-anchor": "end" });
            });
            const dy = P.y + HH + b.rules.length * RH + RH / 2;
            T(g, P.x + 10, dy + 4, "default", "small muted");
            badge(g, P.x + 100, dy, f.default, 50);
            if (!b.rules.length) {
                T(g, P.x + 160, dy + 4, "no rules", "small muted");
            }
            const dv = hitsOf(m.fam, "filter", f.hook, "default");
            if (dv !== null) {
                T(g, P.x + P.w - 10, dy + 4, hitsText(dv), "small hits" + (dv ? "" : " zero"), { "text-anchor": "end" });
            }
        }));

        ["L", "R"].forEach(side => order[side].forEach(id => {
            const n = m.nodes[id], P = pos[K(side, id)];
            const g = S("g", { "data-node": id, class: [n.kind === "ft" ? "ft" : "", n.orphan ? "orphan" : "", n.missing ? "missing" : ""].join(" ") }, gN);
            S("rect", { x: P.x, y: P.y, width: P.w, height: P.h, rx: 4, class: "box" }, g);
            head(g, P);
            T(g, P.x + 10, P.y + 19, trunc(n.label, 20), "mono head");
            const rx = n.missing ? P.x + P.w - 10 : P.x + P.w - 32;
            if (!n.missing) {
                caret(g, P, K(side, id), n.label);
            }
            if (n.kind === "ft") {
                T(g, rx, P.y + 19, n.missing ? "⚠ not defined" : "flowtable · fast path", n.missing ? "warn" : "small muted", { "text-anchor": "end" });
                if (!P.fold) {
                    T(g, P.x + 10, P.y + HH + RH / 2 + 4, trunc(n.info.interfaces.join("  ⇄  "), 38), "mono ref");
                }
                return;
            }
            let note = n.missing ? "⚠ not defined" : n.orphan ? "⚠ nothing jumps here" : `${n.info.rules.length} rule${n.info.rules.length === 1 ? "" : "s"}`;
            if (P.fold && !n.orphan && !n.missing) {
                note += ` · default ${n.info.default}`;
            }
            const ct = n.missing ? null : hitsTotal(m.fam, "chain", n.label);
            if (ct !== null) {
                note += ` · ${hitsText(ct)}`;
            }
            T(g, rx, P.y + 19, note, n.missing || n.orphan ? "warn" : "small muted", { "text-anchor": "end" });
            if (P.fold) {
                return;
            }
            n.info.rules.forEach(r => {
                const R = pos[K(side, `crule:${n.label}:${r.n}`)];
                const rg = S("g", { "data-node": `crule:${n.label}:${r.n}`, "data-row": `${side}|crule:${n.label}:${r.n}`, class: r.disabled ? "disabled" : "" }, gN);
                S("rect", { x: R.x + 1, y: R.y, width: R.w - 2, height: RH, class: "row-hit" }, rg);
                T(rg, R.x + 10, R.cy + 4, String(r.n), "mono muted");
                badge(rg, R.x + 38, R.cy, r.action, 54);
                const hv = hitsOf(m.fam, "chain", n.label, r.n);
                const h = hv === null ? trunc(hint(r), 16) : hitsText(hv);
                // With hits on the right, the hint moves into the label when there is no description.
                const label = r.description || (hv === null ? (h ? "" : `rule ${r.n}`) : hint(r) || `rule ${r.n}`);
                T(rg, R.x + 100, R.cy + 4, trunc(label, Math.max(8, 26 - Math.ceil(h.length * 1.05))), "");
                T(rg, R.x + R.w - 10, R.cy + 4, h, hv === null ? "mono small muted" : "mono small hits" + (hv ? "" : " zero"), { "text-anchor": "end" });
            });
            if (!n.missing) {
                const dy = P.y + HH + n.info.rules.length * RH + RH / 2;
                const dg = S("g", { "data-row": `${side}|default|${id}` }, g);
                S("rect", { x: P.x + 1, y: dy - RH / 2, width: P.w - 2, height: RH, class: "row-hit" }, dg);
                T(dg, P.x + 10, dy + 4, "default", "small muted");
                badge(dg, P.x + 100, dy, n.info.default, 50);
                const dv = hitsOf(m.fam, "chain", n.label, "default");
                if (dv !== null) {
                    const shared = isShared(m.fam, "chain", n.label, "default");
                    T(dg, P.x + P.w - 10, dy + 4, hitsText(dv) + (shared ? " (shared)" : ""), "mono small hits" + (dv ? "" : " zero"), { "text-anchor": "end" });
                }
            }
        }));

        ["L", "R"].forEach(side => grpIds.forEach(id => {
            const P = pos[K(side, id)];
            if (!P) {
                return;
            }
            const n = m.nodes[id], gr = n.info;
            const g = S("g", { "data-node": id, class: (n.orphan ? "orphan" : "") + (n.missing ? " missing" : "") }, gN);
            S("rect", { x: P.x, y: P.y, width: P.w, height: P.h, rx: 12, class: "box grp" }, g);
            T(g, P.x + 12, P.y + 18, trunc(n.label, 22), "mono ref");
            let sub = `${gr.type} · ${gr.values.length}`;
            let cls = "small muted";
            if (n.missing) {
                sub = "⚠ not defined";
                cls = "warn";
            } else if (n.orphan) {
                sub = "⚠ unused";
                cls = "warn";
            } else if (!gr.used_by.length && gr.used_elsewhere) {
                sub = `${gr.type} · used by ${m.fam === "ipv4" ? "IPv6" : "IPv4"}`;
            }
            T(g, P.x + 12, P.y + 34, sub, cls);
        }));

        wireHighlight(svg, m.edges, false);
        svg.querySelectorAll("[data-fold]").forEach(c => {
            const toggle = ev => {
                ev.stopPropagation();
                ev.preventDefault();
                const key = m.fam + "|" + c.dataset.fold;
                if (folded.has(key)) {
                    folded.delete(key);
                } else {
                    folded.add(key);
                }
                saveFolded();
                // Keyboard toggles keep focus on the caret; clicks do not.
                render(ev.type === "keydown" ? c.dataset.fold : null);
            };
            c.addEventListener("click", toggle);
            c.addEventListener("keydown", ev => {
                if (ev.key === "Enter" || ev.key === " ") {
                    toggle(ev);
                }
            });
        });
        const legend = [
            ["line", "var(--muted)", "interface bound to filter rule"], ["line", "var(--accent)", "jump to chain"],
            ["line", "var(--ref)", "rule uses group"], ["dash", "var(--info)", "offload to flowtable"],
            ["box", "var(--warn)", "unused, orphan or not defined"], ["text", "", "dots = packets, coloured by interface type"],
        ];
        if (hasL) {
            legend.push(["text", "", "left of the interfaces: outbound rules (and the output hook); right: inbound"]);
        }
        return { el: svg, svg: true, legend: legend, packets: { layer: gD, routes: packetRoutes } };
    }

    // ------------------------------------------------------------------
    // Packet animation for the packet flow. One requestAnimationFrame loop
    // for the current picture; it stops when the picture is replaced, the
    // tab is hidden or Animate packets is off.
    // ------------------------------------------------------------------
    let packetRun = null;
    function startPackets(svg, packets) {
        if (packetRun) {
            packetRun.stop = true;
            packetRun = null;
        }
        if (!packets || !packets.routes.length) {
            return;
        }
        const SPEED = 230; // px per second
        const routes = packets.routes.map(r => Object.assign({ len: r.base.getTotalLength() }, r, {
            tails: r.tails.map(t => ({ path: t.path, row: t.row, len: t.path.getTotalLength() })),
        }));
        const dots = [];
        routes.forEach(r => {
            for (let k = 0; k < 3; k++) {
                const c = S("circle", { r: 3.5, class: "dot", style: `fill: ${r.color}; color: ${r.color}`, opacity: 0 }, packets.layer);
                dots.push({ c: c, r: r, s: -Math.random() * (r.len + 200), tail: null });
            }
        });
        const pick = r => (r.tails.length ? r.tails[Math.floor(Math.random() * r.tails.length)] : null);
        dots.forEach(d => (d.tail = pick(d.r)));
        const run = { stop: false };
        packetRun = run;
        let last = null;
        const flash = row => {
            const el = svg.querySelector(`[data-row="${CSS.escape(row)}"]`);
            if (el) {
                el.classList.remove("hit");
                // restart the transition
                void el.getBBox();
                el.classList.add("hit");
                setTimeout(() => el.classList.remove("hit"), 450);
            }
        };
        const frame = t => {
            if (run.stop || !svg.isConnected) {
                return;
            }
            const dt = last === null ? 0 : Math.min(0.1, (t - last) / 1000);
            last = t;
            const moving = anim && anim.checked && !document.hidden;
            if (moving) {
                dots.forEach(d => {
                    const speed = SPEED * (d.r.fast ? 1.8 : 1);
                    d.s += speed * dt;
                    const tailLen = d.tail ? d.tail.len : 0;
                    const total = d.r.len + tailLen;
                    if (d.s < 0) {
                        d.c.setAttribute("opacity", 0);
                        return;
                    }
                    if (d.s >= total) {
                        if (d.tail) {
                            flash(d.tail.row);
                        }
                        d.s = -Math.random() * 400;
                        d.tail = pick(d.r);
                        d.c.setAttribute("opacity", 0);
                        return;
                    }
                    const p = d.s < d.r.len ? d.r.base.getPointAtLength(d.s) : d.tail.path.getPointAtLength(d.s - d.r.len);
                    d.c.setAttribute("cx", p.x);
                    d.c.setAttribute("cy", p.y);
                    // fade in from the interface, out as it reaches its row
                    const fadeIn = Math.min(1, d.s / 30), fadeOut = Math.min(1, (total - d.s) / 24);
                    d.c.setAttribute("opacity", Math.min(fadeIn, fadeOut));
                });
            }
            requestAnimationFrame(frame);
        };
        requestAnimationFrame(frame);
    }

    // ------------------------------------------------------------------
    // B. Reference map: entities only, in fixed columns
    // ------------------------------------------------------------------
    function viewMap(m) {
        // Mirrored like the packet flow: outbound groups | outbound chains |
        // outbound filters | INTERFACES | inbound filters, flowtables |
        // inbound chains | inbound groups. A rule is outbound when it matches
        // an outbound interface or sits on the output hook. A filter, chain
        // or group used from both sides is drawn on both; both copies light
        // up together. Without outbound rules only the right half is drawn.
        const sideOfRule = r => (r.hook === "output" || r.direction === "outbound" ? "L" : "R");
        const hasL = m.F.filters.some(f => f.rules.some(r => sideOfRule(Object.assign({ hook: f.hook }, r)) === "L"));
        const side = r => (hasL ? sideOfRule(r) : "R");
        const DK = (s, id) => (id.startsWith("if:") ? id : s + "|" + id);

        // Entity edges between drawn copies, merged per pair: rule numbers
        // collect on jump / offload edges.
        const ent = new Map();
        const link = (a, b, k, s, lab, dis) => {
            const key = `${a}|${b}|${k}`;
            if (!ent.has(key)) {
                ent.set(key, { a: a, b: b, k: k, side: s, labs: [], dis: true });
            }
            const E = ent.get(key);
            if (lab) {
                E.labs.push(lab);
            }
            if (!dis) {
                E.dis = false;
            }
        };
        const chainSides = {};
        m.edges.forEach(e => {
            if (e.k === "bound") {
                const r = m.nodes[e.b].info, s = side(r);
                link(e.a, DK(s, "hook:" + r.hook), "bound", s, "", e.dis);
            } else if (e.k === "jump" || e.k === "offload") {
                const r = m.nodes[e.a].info, s = side(r);
                link(DK(s, "hook:" + r.hook), DK(s, e.b), e.k, s, String(r.n), e.dis);
                (chainSides[e.b] = chainSides[e.b] || new Set()).add(s);
            }
        });
        m.edges.forEach(e => {
            if (e.k === "uses") {
                const cid = "chain:" + m.nodes[e.a].info.chain;
                (chainSides[cid] || new Set(["R"])).forEach(s => link(DK(s, cid), DK(s, e.b), "uses", s, "", e.dis));
            }
        });
        Object.values(m.nodes).filter(n => n.kind === "ft").forEach(n => n.info.interfaces.forEach(i => {
            if (m.nodes["if:" + i]) {
                link(DK("R", n.id), "if:" + i, "ft", "R", "", false);
            }
        }));
        const edges = Array.from(ent.values());

        // Drawn nodes: every edge end, plus whatever nothing links (orphans,
        // unused groups, rule-less hooks) on the right -- the output hook on
        // the left when there is a left.
        const dn = {};
        const addDn = key => {
            if (dn[key]) {
                return;
            }
            const s = key.startsWith("L|") ? "L" : key.startsWith("R|") ? "R" : "";
            const id = s ? key.slice(2) : key;
            dn[key] = { key: key, id: id, side: s, n: m.nodes[id] };
        };
        edges.forEach(e => {
            addDn(e.a);
            addDn(e.b);
        });
        Object.values(m.nodes).forEach(n => {
            if (!["if", "hook", "chain", "group", "ft"].includes(n.kind)) {
                return;
            }
            if (n.kind === "if") {
                addDn(n.id);
            } else if (!Object.values(dn).some(d => d.id === n.id)) {
                addDn((hasL && n.id === "hook:output" ? "L|" : "R|") + n.id);
            }
        });
        const nodes = Object.values(dn).filter(d => d.n);

        const COLS = hasL ? ["grpL", "chainL", "hookL", "if", "hookR", "chainR", "grpR"] : ["if", "hookR", "chainR", "grpR"];
        const colName = d => (d.n.kind === "if" ? "if" : (d.n.kind === "group" ? "grp" : d.n.kind === "chain" ? "chain" : "hook") + d.side);
        const H_OF = { if: 34, hook: 34, ft: 40, chain: 32, group: 28 };
        const MAXCH = { if: 16, hook: 10, ft: 12, chain: 24, group: 24 };
        const SLOT = 66, TOP = 36, GAPX = 130, LEFT = 24;
        const labelOf = d => trunc(d.n.label, MAXCH[d.n.kind]);
        const widthOf = d => Math.max(d.n.kind === "hook" ? 100 : d.n.kind === "ft" ? 84 : 96, labelOf(d).length * 7.4 + (d.n.kind === "ft" ? 40 : 28));
        const cols = COLS.map(() => []);
        const ci = {};
        COLS.forEach((c, i) => (ci[c] = i));
        nodes.forEach(d => cols[ci[colName(d)]].push(d));

        // Starting order as the other views list things, then barycentre sweeps.
        const HOOK_RANK = { forward: 0, input: 1, output: 2 };
        const firstUse = {};
        edges.forEach((e, i) => {
            if (!(e.b in firstUse)) {
                firstUse[e.b] = i;
            }
        });
        cols.forEach((col, c) => {
            const name = COLS[c];
            if (name === "if") {
                col.sort((a, b) => MODEL.interfaces.findIndex(i => i.name === a.n.label) - MODEL.interfaces.findIndex(i => i.name === b.n.label));
            } else if (name.startsWith("hook")) {
                col.sort((a, b) => (a.n.kind === b.n.kind ? (HOOK_RANK[a.n.label] ?? 9) - (HOOK_RANK[b.n.label] ?? 9) || a.n.label.localeCompare(b.n.label) : a.n.kind === "hook" ? -1 : 1));
            } else {
                col.sort((a, b) => (firstUse[a.key] ?? 1e6) - (firstUse[b.key] ?? 1e6) || a.n.label.localeCompare(b.n.label));
            }
        });
        const nbrs = {};
        nodes.forEach(d => (nbrs[d.key] = []));
        edges.forEach(e => {
            if (nbrs[e.a] && nbrs[e.b]) {
                nbrs[e.a].push(e.b);
                nbrs[e.b].push(e.a);
            }
        });
        const Y = {};
        const lay = col => {
            let y = TOP;
            col.forEach(d => {
                Y[d.key] = Math.max(Y[d.key] === undefined ? y : Y[d.key], y);
                y = Y[d.key] + SLOT;
            });
        };
        cols.forEach(col => col.forEach((d, i) => (Y[d.key] = TOP + i * SLOT)));
        // Sweep outward from the interfaces, then back.
        const mid = ci.if;
        const sweepOrder = [];
        for (let k = 1; k < COLS.length; k++) {
            [mid + k, mid - k].forEach(c => {
                if (c >= 0 && c < COLS.length) {
                    sweepOrder.push(c);
                }
            });
        }
        sweepOrder.push(mid);
        for (let sweep = 0; sweep < 6; sweep++) {
            sweepOrder.forEach(c => {
                const want = {};
                cols[c].forEach((d, i) => {
                    const ys = nbrs[d.key].filter(k => ci[colName(dn[k])] !== c).map(k => Y[k]);
                    // Orphans, missing names and anything unlinked sink to the bottom.
                    want[d.key] = ys.length && !d.n.orphan && !d.n.missing ? ys.reduce((a, b) => a + b, 0) / ys.length : 1e6 + i;
                });
                if (!COLS[c].startsWith("hook")) {
                    cols[c].sort((a, b) => want[a.key] - want[b.key]);
                }
                cols[c].forEach(d => (Y[d.key] = want[d.key] > 1e5 ? undefined : want[d.key]));
                lay(cols[c]);
            });
        }
        // Up to the top, then each column centred against the tallest.
        cols.forEach(col => {
            if (col.length) {
                const lift = Y[col[0].key] - TOP;
                col.forEach(d => (Y[d.key] -= lift));
            }
        });
        const span = col => (col.length ? Y[col[col.length - 1].key] - Y[col[0].key] : 0);
        const tallestSpan = Math.max(...cols.map(span));
        cols.forEach(col => {
            const down = Math.round((tallestSpan - span(col)) / 2);
            col.forEach(d => (Y[d.key] += down));
        });
        const colW = cols.map(col => Math.max(0, ...col.map(widthOf)));
        const colX = [];
        let x = LEFT;
        colW.forEach((w, i) => {
            colX[i] = x + w / 2;
            x += w + (w ? GAPX : 0);
        });
        const P = {};
        nodes.forEach(d => {
            const h = H_OF[d.n.kind];
            P[d.key] = { x: colX[ci[colName(d)]], y: Y[d.key] + h / 2, w: widthOf(d), h: h };
        });
        const W = Math.max(600, x - GAPX + LEFT);
        const H = Math.max(240, Math.max(...nodes.map(d => Y[d.key] + SLOT)) + 4);

        const svg = newSvg(W, H);
        const gE = S("g", {}, svg);
        const gN = S("g", {}, svg);
        const gL = S("g", {}, svg);
        const TITLES = { grpL: "Groups", chainL: "Chains", hookL: "Outbound filters", if: "Interfaces", hookR: hasL ? "Inbound filters · flowtables" : "Filters · flowtables", chainR: "Chains", grpR: "Groups" };
        COLS.forEach((c, i) => {
            if (colW[i]) {
                T(gN, colX[i] - colW[i] / 2, 14, TITLES[c].toUpperCase(), "muted small");
            }
        });

        // Ports: on the right half an edge leaves its source's right side and
        // enters its target's left side; on the left half the reverse. Ends are
        // spread along a side, sorted by the far end's height. Hook -> flowtable
        // loops out of the hook's right side into the flowtable's right side;
        // flowtable -> interface runs from the flowtable's left side.
        const ports = { L: {}, R: {} }; // side of the node -> node key -> list
        const at = (nodeKey, nodeSide, entry) => ((ports[nodeSide][nodeKey] = ports[nodeSide][nodeKey] || []).push(entry));
        edges.forEach(e => {
            if (!P[e.a] || !P[e.b]) {
                return;
            }
            if (e.k === "ft") {
                at(e.a, "L", { e: e, far: e.b, end: "a" });
                at(e.b, "R", { e: e, far: e.a, end: "b" });
            } else if (e.k === "offload") {
                at(e.a, "R", { e: e, far: e.b, end: "a" });
                at(e.b, "R", { e: e, far: e.a, end: "b" });
            } else if (e.side === "R") {
                at(e.a, "R", { e: e, far: e.b, end: "a" });
                at(e.b, "L", { e: e, far: e.a, end: "b" });
            } else {
                at(e.a, "L", { e: e, far: e.b, end: "a" });
                at(e.b, "R", { e: e, far: e.a, end: "b" });
            }
        });
        const port = {};
        ["L", "R"].forEach(ns => Object.keys(ports[ns]).forEach(key => {
            const list = ports[ns][key].sort((p, q) => P[p.far].y - P[q.far].y);
            const N = P[key], step = Math.min(10, (N.h - 8) / Math.max(1, list.length - 1));
            list.forEach((p, i) => {
                const dy = list.length > 1 ? (i - (list.length - 1) / 2) * step : 0;
                port[`${p.e.a}|${p.e.b}|${p.e.k}|${p.end}`] = { x: ns === "L" ? N.x - N.w / 2 - 3 : N.x + N.w / 2 + 3, y: N.y + dy };
            });
        }));
        const labels = [];
        edges.forEach(e => {
            const s0 = port[`${e.a}|${e.b}|${e.k}|a`], t0 = port[`${e.a}|${e.b}|${e.k}|b`];
            if (!s0 || !t0) {
                return;
            }
            let d;
            if (e.k === "offload") {
                const bulge = Math.max(s0.x, t0.x) + 46;
                d = `M${s0.x},${s0.y} C${bulge},${s0.y} ${bulge},${t0.y} ${t0.x},${t0.y}`;
            } else if (e.k === "ft") {
                const dx = Math.max(40, (s0.x - t0.x) / 2);
                d = `M${t0.x},${t0.y} C${t0.x + dx},${t0.y} ${s0.x - dx},${s0.y} ${s0.x},${s0.y}`;
            } else if (e.side === "R") {
                const dx = Math.max(40, (t0.x - s0.x) / 2);
                d = `M${s0.x},${s0.y} C${s0.x + dx},${s0.y} ${t0.x - dx},${t0.y} ${t0.x},${t0.y}`;
            } else {
                const dx = Math.max(40, (s0.x - t0.x) / 2);
                d = `M${s0.x},${s0.y} C${s0.x - dx},${s0.y} ${t0.x + dx},${t0.y} ${t0.x},${t0.y}`;
            }
            const a = dn[e.a].id, b = dn[e.b].id;
            // Interface -> filter lines need no arrow (as in the packet flow).
            S("path", { d: d, class: `e e-${e.k}${e.dis ? " e-dis" : ""}`, "data-a": a, "data-b": b, "marker-end": e.k === "bound" ? null : `url(#viz-ar-${e.k})` }, gE);
            if (e.labs.length) {
                const right = e.k === "offload" || e.side === "L";
                labels.push({ a: a, b: b, x: right ? t0.x + 8 : t0.x - 10, y: t0.y, anchor: right ? "start" : "end", text: "#" + e.labs.join(",#") });
            }
        });
        // Rule-number labels sit by the arrow head; nudge apart any that touch.
        labels.sort((p, q) => p.x - q.x || p.y - q.y);
        for (let i = 1; i < labels.length; i++) {
            const p = labels[i - 1], q = labels[i];
            if (Math.abs(p.x - q.x) < 1 && q.y - p.y < 13) {
                q.y = p.y + 13; // a 10px label is ~12.5px tall
            }
        }
        labels.forEach(l => T(gL, l.x, l.y - 3, l.text, "mono small muted halo", { "text-anchor": l.anchor, "data-a": l.a, "data-b": l.b }));

        nodes.forEach(d => {
            const n = d.n, p = P[d.key], w = p.w, h = p.h;
            const g = S("g", { "data-node": n.id, class: `k-${n.kind}${n.orphan ? " orphan" : ""}${n.missing ? " missing" : ""}` }, gN);
            const x0 = p.x - w / 2, y0 = p.y - h / 2;
            if (n.kind === "hook") {
                S("polygon", { points: `${x0 + 12},${y0} ${x0 + w - 12},${y0} ${x0 + w},${p.y} ${x0 + w - 12},${y0 + h} ${x0 + 12},${y0 + h} ${x0},${p.y}`, class: "shape" }, g);
            } else if (n.kind === "ft") {
                S("polygon", { points: `${p.x},${y0} ${x0 + w},${p.y} ${p.x},${y0 + h} ${x0},${p.y}`, class: "shape" }, g);
            } else if (n.kind === "group") {
                S("rect", { x: x0, y: y0, width: w, height: h, rx: h / 2, class: "shape" }, g);
            } else if (n.kind === "if") {
                S("rect", { x: x0, y: y0, width: w, height: h, rx: 5, class: "shape", style: `stroke: ${ifColor(n.info)}` }, g);
            } else {
                S("rect", { x: x0, y: y0, width: w, height: h, rx: 3, class: "shape" }, g);
            }
            T(g, p.x, p.y + 4, labelOf(d), n.kind === "hook" ? "head" : "mono" + (n.kind === "group" ? " ref" : ""), { "text-anchor": "middle" });
            if (n.missing || n.orphan) {
                T(g, p.x, y0 - 5, "⚠ " + (n.missing ? "not defined" : n.kind === "group" ? "unused" : "orphan"), "warn", { "text-anchor": "middle" });
            }
            if (n.kind === "if") {
                T(g, p.x, y0 + h + 12, ifLabel(n.info), "small muted", { "text-anchor": "middle" });
            } else if ((n.kind === "chain" || n.kind === "hook") && !n.missing) {
                const tv = hitsTotal(m.fam, n.kind === "chain" ? "chain" : "filter", n.label);
                if (tv !== null) {
                    T(g, p.x, y0 + h + 12, hitsText(tv), "small hits halo" + (tv ? "" : " zero"), { "text-anchor": "middle" });
                }
            }
        });
        // Highlight by real ids: one hop along the merged edges, both copies.
        wireHighlight(svg, edges.map(e => ({ a: dn[e.a].id, b: dn[e.b].id })), true);
        const legend = [
            ["box", "var(--if-lan)", "interface (border = type)"], ["box", "var(--accent)", "filter hook"], ["box", "var(--line-strong)", "chain"],
            ["box", "var(--ref)", "group"], ["box", "var(--info)", "flowtable"], ["line", "var(--accent)", "jump (#rule)"],
            ["line", "var(--ref)", "uses"], ["box", "var(--warn)", "nothing points at it, or not defined"],
        ];
        if (hasL) {
            legend.push(["text", "", "left of the interfaces: outbound rules (and the output hook); right: inbound"]);
        }
        return { el: svg, svg: true, legend: legend };
    }

    // ------------------------------------------------------------------
    // C. Zone matrix (worked out in Python: model.families[f].zones)
    // ------------------------------------------------------------------
    const VERDICT = { open: "Open", limited: "Limited", replies: "Replies only", blocked: "Blocked", unknown: "Unknown" };
    let zoneCells = {};
    let zoneHits = null; // {"<from>><to>": {deny, accept}} while the overlay is on
    // Observed log hits in one zone cell: "<deny> dropped · <accept> accepted".
    function zoneObs(z) {
        const parts = [];
        if (z.deny) {
            parts.push(`${fmtHits(z.deny)} dropped`);
        }
        if (z.accept) {
            parts.push(`${fmtHits(z.accept)} accepted`);
        }
        return parts.join(" · ");
    }
    function viewZones(m) {
        const Z = m.F.zones;
        zoneCells = Z.cells;
        const hm = famHits(m.fam);
        zoneHits = hm ? hm.zones : null;
        const wrap = document.createElement("div");
        wrap.className = "zm-wrap";
        if (!MODEL.interfaces.length) {
            wrap.innerHTML = `<p class="muted viz-empty">No interfaces yet. Add interfaces (and give them a type) to see who can talk to whom.</p>`;
            return { el: wrap, legend: [] };
        }
        const ifs = {};
        MODEL.interfaces.forEach(i => (ifs[i.name] = i));
        const chip = n => (n === "router" ? '<span class="zchip" style="background:var(--accent)"></span>' : `<span class="zchip" style="background:${ifColor(ifs[n])}"></span>`);
        const nets = n => (Z.networks && Z.networks[n] && Z.networks[n].length ? `<span class="muted mono">${esc(Z.networks[n].join(", "))}</span>` : "");
        const sub = n => (n === "router" ? "the firewall itself" : esc(ifs[n].description || ifLabel(ifs[n])));
        let h = `<table class="zm"><thead><tr><th class="corner">from ↓ &nbsp; to →</th>`;
        Z.dests.forEach(d => {
            h += `<th data-col="${esc(d)}">${chip(d)}${esc(d)}<span class="muted">${d === "router" ? "Router" : esc(ifLabel(ifs[d]))}</span></th>`;
        });
        h += "</tr></thead><tbody>";
        Z.sources.forEach(s => {
            h += `<tr><th data-row="${esc(s)}">${chip(s)}${esc(s)}<span class="muted">${sub(s)}</span>${nets(s)}</th>`;
            Z.dests.forEach(d => {
                if (s === d) {
                    h += `<td class="self"></td>`;
                    return;
                }
                const key = `${s}>${d}`, c = Z.cells[key];
                const svc = c.services.slice(0, 3).map(x => esc(trunc(x, 22))).join("<br>") + (c.services.length > 3 ? `<br>+${c.services.length - 3} more` : "");
                const exc = c.exceptions.length ? `<div class="ex">except ${esc(trunc(c.exceptions[0], 20))}${c.exceptions.length > 1 ? ` +${c.exceptions.length - 1}` : ""}</div>` : "";
                const fast = c.fast_path ? `<div class="fast">⚡ offloaded (${esc(c.fast_path)})</div>` : "";
                let obs = "";
                if (zoneHits) {
                    const z = zoneHits[key] || { deny: 0, accept: 0 };
                    const odd = c.verdict === "blocked" && z.accept > 0;
                    obs = z.deny || z.accept
                        ? `<div class="obs${odd ? " obs-warn" : ""}"${odd ? ' title="Judged blocked, but Graylog logged accepted traffic here"' : ""}>${odd ? "⚠ " : ""}${esc(zoneObs(z))}</div>`
                        : `<div class="obs muted">no logged hits</div>`;
                }
                h += `<td class="v-${c.verdict}" data-cell="${esc(key)}" data-row="${esc(s)}" data-col="${esc(d)}" tabindex="0"><b>${VERDICT[c.verdict]}</b><div class="ch">${esc(c.chain || (c.via ? "" : "filter default"))}</div><div class="sv">${svc}</div>${exc}${fast}${obs}</td>`;
            });
            h += "</tr>";
        });
        h += "</tbody></table>";
        wrap.innerHTML = h;
        const tds = Array.from(wrap.querySelectorAll("td[data-cell]"));
        tds.forEach(td => {
            td.addEventListener("mouseenter", () => tds.forEach(o => o.classList.toggle("dim", o.dataset.row !== td.dataset.row && o.dataset.col !== td.dataset.col)));
            td.addEventListener("mouseleave", () => tds.forEach(o => o.classList.remove("dim")));
            const pick = () => {
                tds.forEach(o => o.classList.remove("sel"));
                td.classList.add("sel");
                showCell(td.dataset.row, td.dataset.col, zoneCells[td.dataset.cell]);
            };
            td.addEventListener("click", pick);
            td.addEventListener("keydown", ev => {
                if (ev.key === "Enter" || ev.key === " ") {
                    ev.preventDefault();
                    pick();
                }
            });
        });
        return {
            el: wrap, legend: [
                ["box", "var(--ok)", "open: new connections allowed"], ["box", "var(--info)", "limited: only the listed services"],
                ["box", "var(--muted)", "replies only: nothing new gets in"], ["box", "var(--danger)", "blocked"],
                ...(zoneHits ? [["text", "", `bottom line: Graylog log hits in the last ${HITS.label} by each line's in / out interface; only rules and defaults with logging on are counted`]] : []),
                ["text", "", Object.values(Z.networks || {}).some(n => n.length)
                    ? "worked out from the rules and each interface's connected subnets; an interface without a static address stands for everything not behind another one"
                    : "worked out from the rules; no interface addresses are recorded, so address and group limits count as “some traffic”"],
            ],
        };
    }

    // ------------------------------------------------------------------
    // D. Rule sankey: interfaces -> chains -> what the rules do
    // ------------------------------------------------------------------
    function viewSankey(m) {
        const NW = 16, GAP = 14;
        const VCOL = { accept: "var(--ok)", drop: "var(--danger)", reject: "var(--warn)", continue: "var(--muted)", return: "var(--muted)", offload: "var(--info)" };
        const links = [];
        const bind = {};
        m.F.filters.forEach(f => f.rules.forEach(r => {
            if (!r.disabled && r.interface && r.action === "jump" && m.nodes["chain:" + r.target] && !m.nodes["chain:" + r.target].missing) {
                (bind[r.target] = bind[r.target] || new Set()).add(r.interface);
            }
        }));
        // Hits mode: band width = Graylog log hits (logged rules only), split
        // per interface by each line's IN= / OUT=. Otherwise: rule counts.
        const HM = famHits(m.fam);
        Object.keys(bind).forEach(c => {
            const ch = m.nodes["chain:" + c].info;
            const live = ch.rules.filter(r => !r.disabled);
            const per = {};
            if (HM) {
                const perIf = HM.sankey[c] || {};
                bind[c].forEach(i => {
                    if (perIf[i]) {
                        links.push({ a: "if:" + i, b: "chain:" + c, v: perIf[i] });
                    }
                });
                live.forEach(r => {
                    const v = hitsOf(m.fam, "chain", c, r.n);
                    if (v) {
                        per[r.action] = (per[r.action] || 0) + v;
                    }
                });
                const dv = hitsOf(m.fam, "chain", c, "default");
                if (dv) {
                    per[ch.default] = (per[ch.default] || 0) + dv;
                }
            } else {
                const total = live.length + 1;
                bind[c].forEach(i => links.push({ a: "if:" + i, b: "chain:" + c, v: total / bind[c].size }));
                live.forEach(r => (per[r.action] = (per[r.action] || 0) + 1));
                per[ch.default] = (per[ch.default] || 0) + 1;
            }
            Object.keys(per).forEach(a => links.push({ a: "chain:" + c, b: "verdict:" + a, v: per[a] }));
        });
        const offloads = new Set();
        m.F.filters.forEach(f => f.rules.forEach(r => {
            if (!r.disabled && r.action === "offload" && m.nodes["ft:" + r.target] && !m.nodes["ft:" + r.target].missing) {
                offloads.add(r.target);
            }
        }));
        // Offloaded flows skip the chains and are never logged: rules mode only.
        (HM ? [] : Array.from(offloads)).forEach(n => {
            const ifs = m.nodes["ft:" + n].info.interfaces.filter(i => m.nodes["if:" + i]);
            ifs.forEach(i => links.push({ a: "if:" + i, b: "ft:" + n, v: 1 }));
            if (ifs.length) {
                links.push({ a: "ft:" + n, b: "verdict:offload", v: ifs.length });
            }
        });
        if (!links.length) {
            const p = document.createElement("p");
            p.className = "muted viz-empty";
            p.textContent = HM
                ? `No log hits in the last ${HITS.label} on chains a filter rule jumps to from an interface (only rules and defaults with logging on are counted).`
                : "No filter rule jumps from an interface to a chain yet, so there is nothing to flow.";
            return { el: p, legend: [] };
        }
        const colOf = id => (id.startsWith("if:") ? 0 : id.startsWith("verdict:") ? 2 : 1);
        const cols = [[], [], []];
        links.forEach(l => [l.a, l.b].forEach(id => {
            if (!cols[colOf(id)].includes(id)) {
                cols[colOf(id)].push(id);
            }
        }));
        const val = {};
        cols.forEach(c => c.forEach(id => {
            const inn = links.filter(l => l.b === id).reduce((s, l) => s + l.v, 0);
            const out = links.filter(l => l.a === id).reduce((s, l) => s + l.v, 0);
            val[id] = Math.max(inn, out);
        }));
        const vorder = ["accept", "continue", "return", "offload", "reject", "drop"];
        cols[2].sort((a, b) => vorder.indexOf(a.slice(8)) - vorder.indexOf(b.slice(8)));
        const W = 1140;
        const H = Math.max(420, Math.max(cols[0].length, cols[1].length) * 46 + 60);
        const k = Math.min.apply(null, cols.map(c => (H - 60 - GAP * (c.length - 1)) / c.reduce((s, id) => s + val[id], 0)));
        const X = [170, W / 2 - NW / 2, W - 190];
        const pos = {};
        cols.forEach((c, ci) => {
            const tot = c.reduce((s, id) => s + val[id] * k, 0) + GAP * (c.length - 1);
            let y = (H - tot) / 2;
            c.forEach(id => {
                pos[id] = { x: X[ci], y: y, h: val[id] * k, oin: 0, oout: 0 };
                y += val[id] * k + GAP;
            });
        });
        const color = id => {
            if (id.startsWith("if:")) {
                return ifColor(m.nodes[id].info);
            }
            if (id.startsWith("verdict:")) {
                return VCOL[id.slice(8)] || "var(--muted)";
            }
            return id.startsWith("ft:") ? "var(--info)" : "var(--accent)";
        };
        const svg = newSvg(W, H);
        const gE = S("g", {}, svg);
        const gN = S("g", {}, svg);
        links.forEach(l => {
            const A = pos[l.a], B = pos[l.b], h = l.v * k;
            const x0 = A.x + NW, x1 = B.x, s0 = A.y + A.oout, t0 = B.y + B.oin, xm = (x0 + x1) / 2;
            A.oout += h;
            B.oin += h;
            const d = `M${x0},${s0} C${xm},${s0} ${xm},${t0} ${x1},${t0} L${x1},${t0 + h} C${xm},${t0 + h} ${xm},${s0 + h} ${x0},${s0 + h} Z`;
            S("path", { d: d, class: "band", style: `fill: ${colOf(l.b) === 2 ? color(l.b) : color(l.a)}`, "data-a": l.a, "data-b": l.b }, gE);
        });
        Object.keys(pos).forEach(id => {
            const p = pos[id];
            const g = S("g", { "data-node": id }, gN);
            S("rect", { x: p.x, y: p.y, width: NW, height: Math.max(p.h, 2), rx: 2, style: `fill: ${color(id)}` }, g);
            const ci = colOf(id), name = id.slice(id.indexOf(":") + 1), left = ci === 0, tx = left ? p.x - 8 : p.x + NW + 8;
            const label = ci === 2 && name === "offload" ? "fast path" : name;
            T(g, tx, p.y + p.h / 2 + 1, trunc(label, 22), ci === 1 ? "mono head halo" : "head halo", { "text-anchor": left ? "end" : "start" });
            let sub;
            if (HM) {
                sub = (ci === 0 ? ifLabel(m.nodes[id].info) + " · " : "") + hitsText(Math.round(val[id]));
            } else if (ci === 2) {
                sub = `${Math.round(val[id])} rule${Math.round(val[id]) === 1 ? "" : "s"}`;
            } else if (ci === 1) {
                sub = id.startsWith("ft:") ? "flowtable" : `${m.nodes[id].info.rules.filter(r => !r.disabled).length} rules + default`;
            } else {
                sub = ifLabel(m.nodes[id].info);
            }
            T(g, tx, p.y + p.h / 2 + 14, sub, "small muted halo", { "text-anchor": left ? "end" : "start" });
        });
        wireHighlight(svg, links.map(l => ({ a: l.a, b: l.b })), false);
        return {
            el: svg, svg: true, legend: [
                ["box", "var(--ok)", "accept"], ["box", "var(--danger)", "drop"], ["box", "var(--warn)", "reject"],
            ].concat(HM ? [
                ["text", "", `band width = Graylog log hits in the last ${HITS.label}; only rules and defaults with logging on are counted, offloaded flows are not logged`],
            ] : [
                ["box", "var(--info)", "offloaded"],
                ["text", "", "band width = number of rules (disabled ones left out), not traffic"],
            ]),
        };
    }

    // ------------------------------------------------------------------
    // Details panel
    // ------------------------------------------------------------------
    let model;
    const panel = document.getElementById("viz-panel");
    const link = (href, text) => (href ? `<a class="btn btn-sm" href="${esc(href)}">${esc(text)}</a>` : "");
    function groupHref(g) {
        const t = g.type.replace(/-group$/, "");
        return URLS.group + "#" + (t === "address" || t === "network" ? `${model.fam}-${t}` : t);
    }
    function ruleRows(rules, chain, name) {
        const kind = chain ? "chain" : "filter";
        const hitCell = n => {
            const v = hitsOf(model.fam, kind, name, n);
            return HITS ? `<td class="hits-cell">${v === null ? "" : `<span class="${v ? "" : "muted"}">${esc(hitsText(v))}</span>`}</td>` : "";
        };
        const dv = hitsOf(model.fam, kind, name, "default");
        const defRow = HITS && dv !== null
            ? `<tr><td class="n">def</td><td></td><td class="muted">default action${isShared(model.fam, kind, name, "default") ? " (prefix shared with another chain)" : ""}</td>${hitCell("default")}</tr>` : "";
        return `<table>${rules.map(r => {
            const detail = chain
                ? [hint(r), r.src ? "from " + endpointText(r.src) : "", r.dst ? "to " + endpointText(r.dst) : ""].filter(Boolean).join(" ")
                : `${r.target}${r.interface ? ` · ${r.direction === "outbound" ? "out" : "in"} ${r.interface}` : ""}`;
            return `<tr><td class="n">${esc(r.n)}</td><td>${act(r.action)}</td><td>${esc(r.description || "")}${r.disabled ? ' <span class="muted">(disabled)</span>' : ""}${r.log ? ' <span class="muted">log</span>' : ""}<br><span class="muted mono">${esc(detail)}</span></td>${hitCell(r.n)}</tr>`;
        }).join("")}${defRow}</table>`;
    }
    function blank() {
        panel.innerHTML = `<div class="kind">Details</div><p class="muted">Hover anything to trace it. Click for details and a link to edit it.</p>`;
    }
    function showPanel(id) {
        const n = model.nodes[id];
        if (!n) {
            if (id.startsWith("verdict:")) {
                const a = id.slice(8);
                panel.innerHTML = `<div class="kind">Outcome</div><h3>${esc(a === "offload" ? "fast path" : a)}</h3><p class="muted">Enabled chain rules whose action is ${esc(a)}, plus chain defaults, across the chains interfaces jump to.</p>`;
            }
            return;
        }
        const users = model.edges.filter(e => e.b === id && e.k !== "contain").map(e => model.nodes[e.a]).filter(Boolean);
        const missing = what => `<p class="viz-warn">⚠ Referenced, but no ${what} by this name exists in this config.</p>`;
        let h = "";
        if (n.kind === "if") {
            const i = n.info;
            h = `<div class="kind">Interface · ${esc(ifLabel(i))}</div><h3 class="mono">${esc(i.name)}</h3><p class="muted">${esc(i.description || "")}</p>`;
            h += (i.addresses && i.addresses.length)
                ? `<div class="sec">Addresses</div><ul>${i.addresses.map(a => `<li class="mono">${esc(a)}</li>`).join("")}</ul>`
                : `<p class="muted">No addresses recorded. Import, Pull addresses on the push page, or edit the interface to add them; the zone matrix uses them.</p>`;
            if (i.known === false) {
                h += `<p class="viz-warn">Rules or flowtables use this name, but it is not on the Interfaces page, so it has no type or colour.</p>`;
            }
            const rs = model.edges.filter(e => e.a === id && e.k === "bound").map(e => model.nodes[e.b]);
            h += `<div class="sec">Filter rules</div><ul>${rs.map(r => `<li>${esc(r.info.hook)} ${esc(r.info.n)} → <span class="mono">${esc(r.info.target)}</span>${r.info.disabled ? " (disabled)" : ""}</li>`).join("") || '<li class="muted">none</li>'}</ul>`;
            h += link(URLS.iface + "#if-" + (i.type || "unassigned"), "Open in Interfaces");
        } else if (n.kind === "hook") {
            h = `<div class="kind">Filter</div><h3>${esc(n.label)}</h3><p class="muted">${esc(n.info.description || "")}</p><div>default ${act(n.info.default)}</div>${ruleRows(n.info.rules, false, n.label)}${link(URLS.filter + "#" + model.fam + n.label, "Open in Filters")}`;
        } else if (n.kind === "rule") {
            const r = n.info;
            h = `<div class="kind">Filter rule</div><h3>${esc(r.hook)} ${esc(r.n)}</h3><p>${esc(r.description || "")}</p><p>${act(r.action)} <span class="mono">${esc(r.target)}</span>${r.interface ? ` for ${r.direction === "outbound" ? "outbound" : "inbound"} <span class="mono">${esc(r.interface)}</span>` : ""}</p>${r.disabled ? '<p class="muted">Disabled: pushed with <span class="mono">disable</span>, so it matches nothing.</p>' : ""}${link(URLS.filter + "#" + model.fam + r.hook, "Open in Filters")}`;
        } else if (n.kind === "chain") {
            const c = n.info;
            h = `<div class="kind">Chain</div><h3 class="mono">${esc(n.label)}</h3>`;
            if (n.missing) {
                h += missing("chain");
            } else {
                h += `<p class="muted">${esc(c.description || "")}</p><div>default ${act(c.default)}</div>`;
                if (n.orphan) {
                    h += `<p class="viz-warn">⚠ No filter rule jumps here, so it never sees traffic.</p>`;
                } else if (c.extra_ref && !c.jumped_by.length) {
                    h += `<p class="muted">Only extra config mentions this chain.</p>`;
                } else {
                    h += `<div class="sec">Reached from</div><ul>${c.jumped_by.map(j => `<li>${esc(j)}</li>`).join("")}</ul>`;
                }
                h += `<div class="sec">Rules</div>${ruleRows(c.rules, true, n.label)}${link(URLS.chain + "#" + model.fam + n.label, "Open in Chains")}`;
            }
        } else if (n.kind === "crule") {
            const r = n.info;
            h = `<div class="kind">Chain rule</div><h3><span class="mono">${esc(r.chain)}</span> ${esc(r.n)}</h3><p>${esc(r.description || "")}</p><p>${act(r.action)} <span class="mono">${esc(hint(r))}</span></p>`;
            h += `<p class="muted">from ${esc(endpointText(r.src))}${r.sport ? " port " + esc(endpointText(r.sport)) : ""}<br>to ${esc(endpointText(r.dst))}${r.dport ? " port " + esc(endpointText(r.dport)) : ""}</p>`;
            const rv = hitsOf(model.fam, "chain", r.chain, r.n);
            if (HITS) {
                h += rv === null ? '<p class="muted">Logging is off for this rule, so Graylog has no count for it.</p>'
                    : `<p><b>${esc(hitsText(rv))}</b> <span class="muted">in the last ${esc(HITS.label)}</span></p>`;
            }
            h += (r.disabled ? '<p class="muted">Disabled.</p>' : "") + link(URLS.chain + "#" + model.fam + r.chain, "Open in Chains");
        } else if (n.kind === "group") {
            const g = n.info;
            h = `<div class="kind">Group · ${esc(g.type)}${g.shared ? " (shared by IPv4 and IPv6)" : ""}</div><h3 class="mono">${esc(n.label)}</h3>`;
            if (n.missing) {
                h += missing("group");
            } else {
                h += `<p class="muted">${esc(g.description || "")}</p><ul>${g.values.slice(0, 30).map(v => `<li class="mono">${esc(v)}</li>`).join("")}${g.values.length > 30 ? `<li class="muted">+${g.values.length - 30} more</li>` : ""}</ul>`;
                if (n.orphan) {
                    h += `<p class="viz-warn">⚠ No rule uses this group.</p>`;
                } else if (g.used_by.length) {
                    h += `<div class="sec">Used by</div><ul>${g.used_by.map(u => `<li><span class="mono">${esc(u.chain)}</span> rule ${esc(u.n)}</li>`).join("")}</ul>`;
                } else if (g.used_elsewhere) {
                    h += `<p class="muted">Used by ${model.fam === "ipv4" ? "IPv6" : "IPv4"} rules only.</p>`;
                } else if (g.extra_ref) {
                    h += `<p class="muted">Only extra config mentions this group.</p>`;
                } else {
                    h += `<p class="muted">Chain and filter rules cannot use this group type; extra config can.</p>`;
                }
                h += link(groupHref(g), "Open in Groups");
            }
        } else if (n.kind === "ft") {
            const f = n.info;
            h = `<div class="kind">Flowtable</div><h3 class="mono">${esc(n.label)}</h3>`;
            if (n.missing) {
                h += missing("flowtable");
            } else {
                h += `<p>Established flows between <span class="mono">${esc(f.interfaces.join(", "))}</span> skip the chains entirely.</p>`;
                h += f.offloaded_by.length ? `<div class="sec">Offloaded by</div><ul>${f.offloaded_by.map(o => `<li>${esc(o)}</li>`).join("")}</ul>` : `<p class="viz-warn">⚠ No filter rule offloads to this flowtable.</p>`;
                h += link(URLS.flowtable, "Open in Flowtables");
            }
        }
        panel.innerHTML = h;
    }
    function showCell(src, dst, c) {
        let h = `<div class="kind">${esc(src)} → ${esc(dst)}</div><h3>${VERDICT[c.verdict]}</h3>`;
        if (c.chain) {
            h += `<p class="muted">via ${esc(c.via)} → chain <span class="mono">${esc(c.chain)}</span></p>`;
        }
        if (c.services.length) {
            h += `<div class="sec">Allowed</div><ul>${c.services.map(s => `<li>${esc(s)}</li>`).join("")}</ul>`;
        }
        if (c.exceptions.length) {
            h += `<div class="sec">Dropped or rejected (for some traffic)</div><ul>${c.exceptions.map(s => `<li>${esc(s)}</li>`).join("")}</ul>`;
        }
        if (c.notes && c.notes.length) {
            h += `<div class="sec">Assumed</div><ul>${c.notes.map(s => `<li>${esc(s)}</li>`).join("")}</ul>`;
        }
        if (c.fast_path) {
            h += `<p class="muted">⚡ Established flows are offloaded to flowtable <span class="mono">${esc(c.fast_path)}</span>.</p>`;
        }
        if (zoneHits) {
            const z = zoneHits[`${src}>${dst}`] || { deny: 0, accept: 0 };
            h += `<div class="sec">Seen in Graylog (last ${esc(HITS.label)})</div>`;
            h += z.deny || z.accept ? `<p>${esc(zoneObs(z))}</p>` : '<p class="muted">No logged hits.</p>';
            if (c.verdict === "blocked" && z.accept) {
                h += '<p class="viz-warn">⚠ Worked out as blocked, but logged rules accepted traffic here: a routed network, a rule outside FW-GUI, or an address assumption may be off.</p>';
            }
            h += '<p class="muted small">Only rules and default actions with logging on are counted.</p>';
        }
        h += `<div class="sec">How this was worked out</div><ol>${c.why.map(w => `<li>${esc(w)}</li>`).join("")}</ol>`;
        if (c.chain && model.nodes["chain:" + c.chain] && !model.nodes["chain:" + c.chain].missing) {
            h += link(URLS.chain + "#" + model.fam + c.chain, "Open chain");
        }
        panel.innerHTML = h;
    }

    // ------------------------------------------------------------------
    // Tabs, family, animation, export
    // ------------------------------------------------------------------
    const CAPS = {
        flow: "What happens to a packet? Each interface into the filter hooks, the chain each rule jumps to, rule by rule, and the groups the rules use.",
        map: "What depends on what? Chains nothing jumps to, groups no rule uses and names that are not defined stand out.",
        zones: "Who can talk to whom? Each cell is worked out from the filter and chain rules. Click one to see how.",
        sankey: "Where do the rules end up? Interfaces flow into the chains they jump to, then split by what each rule does.",
    };
    const VIEWS = { flow: viewFlow, map: viewMap, zones: viewZones, sankey: viewSankey };
    const stage = document.getElementById("viz-stage");
    const anim = document.getElementById("viz-anim");
    const animWrap = anim ? anim.closest("label") : null;
    const dl = document.getElementById("viz-download");
    const famBtns = Array.from(document.querySelectorAll("[data-fam]"));
    const tabs = Array.from(document.querySelectorAll(".viz-tabs [data-view]"));
    let view = "flow";
    let fam = MODEL.families.ipv4.empty && !MODEL.families.ipv6.empty ? "ipv6" : "ipv4";
    let ifType = null;

    // Folded packet-flow boxes ("<family>|<node id>"), kept for the browser
    // tab per config so a reload or another view keeps them folded.
    const FOLD_KEY = "viz-folded:" + (root.dataset.firewall || "");
    let folded;
    try {
        folded = new Set(JSON.parse(sessionStorage.getItem(FOLD_KEY) || "[]"));
    } catch (e) {
        folded = new Set();
    }
    function saveFolded() {
        try {
            sessionStorage.setItem(FOLD_KEY, JSON.stringify(Array.from(folded)));
        } catch (e) {
            // storage unavailable: folding still works until reload
        }
    }
    const foldBar = document.getElementById("viz-fold");
    if (foldBar) {
        foldBar.addEventListener("click", ev => {
            const b = ev.target.closest("[data-fold-all]");
            if (!b) {
                return;
            }
            Object.values(model.nodes).forEach(n => {
                if (n.kind === "hook" || ((n.kind === "chain" || n.kind === "ft") && !n.missing)) {
                    // A box may be drawn on either side of the interfaces.
                    ["L", "R"].forEach(side => {
                        const key = `${fam}|${side}|${n.id}`;
                        if (b.dataset.foldAll === "collapse") {
                            folded.add(key);
                        } else {
                            folded.delete(key);
                        }
                    });
                }
            });
            saveFolded();
            render();
        });
    }

    // Type filter buttons: All, then each type the config's interfaces use.
    const typeBar = document.getElementById("viz-types");
    const typeInfo = {};
    MODEL.interfaces.forEach(i => {
        const k = typeKey(i);
        if (!typeInfo[k]) {
            const cls = !i.type ? "iftype-none" : i.type === "custom" ? `iftype-c-${i.type_color || "blue"}` : `iftype-${i.type}`;
            typeInfo[k] = { label: !i.type ? "Unassigned" : ifLabel(i), cls: cls };
        }
    });
    const typeKeys = Object.keys(typeInfo).sort((a, b) => {
        const rank = k => (TYPE_ORDER.includes(k) ? TYPE_ORDER.indexOf(k) : k === "none" ? 99 : 50);
        return rank(a) - rank(b) || a.localeCompare(b);
    });
    let typeBtns = [];
    if (typeBar && typeKeys.length > 1) {
        typeBar.innerHTML = `<button type="button" data-iftype="" aria-pressed="true">All</button>` + typeKeys.map(k =>
            `<button type="button" data-iftype="${esc(k)}" aria-pressed="false"><span class="iftype ${typeInfo[k].cls} iftype-bare"><i class="dot"></i>${esc(typeInfo[k].label)}</span></button>`).join("");
        typeBtns = Array.from(typeBar.querySelectorAll("[data-iftype]"));
        typeBtns.forEach(b => b.addEventListener("click", () => {
            ifType = b.dataset.iftype || null;
            render();
        }));
    } else if (typeBar) {
        typeBar.hidden = true;
    }
    const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (anim && reduce) {
        anim.checked = false;
    }

    function legendHtml(items) {
        return items.map(it => {
            if (it[0] === "text") {
                return `<span>${esc(it[2])}</span>`;
            }
            const style = it[0] === "box" ? `background:${it[1]}` : `border-color:${it[1]}`;
            return `<span><i class="${it[0] === "box" ? "" : it[0]}" style="${style}"></i>${esc(it[2])}</span>`;
        }).join("");
    }
    function applyAnim() {
        const svg = stage.querySelector("svg");
        if (!svg || !anim) {
            return;
        }
        // The packet loop reads anim.checked each frame; hide the dots too.
        svg.classList.toggle("no-anim", !anim.checked);
    }
    // focusFold: after a caret toggle, give the same caret focus back.
    function render(focusFold) {
        model = build(fam, ifType);
        tabs.forEach(t => t.classList.toggle("active", t.dataset.view === view));
        famBtns.forEach(b => b.setAttribute("aria-pressed", String(b.dataset.fam === fam)));
        typeBtns.forEach(b => b.setAttribute("aria-pressed", String((b.dataset.iftype || null) === ifType)));
        stage.innerHTML = "";
        let out;
        if (model.F.empty) {
            out = { el: document.createElement("p"), legend: [] };
            out.el.className = "muted viz-empty";
            const famName = fam === "ipv4" ? "IPv4" : "IPv6";
            out.el.textContent = ifType
                ? `No ${famName} filter rules apply to ${typeInfo[ifType].label} interfaces.`
                : `No ${famName} filters or chains in this config yet.`;
        } else {
            out = VIEWS[view](model);
        }
        stage.appendChild(out.el);
        // Needs the picture in the document (path lengths); stops any old loop.
        startPackets(out.el, out.packets);
        document.getElementById("viz-legend").innerHTML = legendHtml(out.legend);
        document.getElementById("viz-cap").textContent = CAPS[view];
        if (animWrap) {
            animWrap.hidden = view !== "flow";
        }
        if (foldBar) {
            foldBar.hidden = view !== "flow" || model.F.empty;
        }
        if (focusFold) {
            const c = stage.querySelector(`[data-fold="${CSS.escape(focusFold)}"]`);
            if (c && c.focus) {
                c.focus({ preventScroll: true });
            }
        }
        if (dl) {
            dl.disabled = !out.svg;
        }
        blank();
        applyAnim();
        if (history.replaceState) {
            history.replaceState(null, "", `#${view}-${fam}${ifType ? "~" + encodeURIComponent(ifType) : ""}`);
        }
    }

    // Standalone SVG: resolve the theme tokens into plain colours so the file
    // looks the same outside the page.
    const PROPS = ["fill", "fill-opacity", "stroke", "stroke-width", "stroke-dasharray", "opacity", "font-family", "font-size", "font-weight", "paint-order", "stroke-linejoin"];
    function downloadSvg() {
        const svg = stage.querySelector("svg");
        if (!svg) {
            return;
        }
        const clone = svg.cloneNode(true);
        const src = svg.querySelectorAll("*");
        const dst = clone.querySelectorAll("*");
        src.forEach((el, i) => {
            const cs = getComputedStyle(el);
            dst[i].setAttribute("style", PROPS.map(p => `${p}:${cs.getPropertyValue(p)}`).join(";"));
        });
        clone.querySelectorAll(".dots").forEach(e => e.remove());
        clone.querySelectorAll("[class]").forEach(e => e.removeAttribute("class"));
        const bg = S("rect", { x: 0, y: 0, width: "100%", height: "100%", style: `fill:${getComputedStyle(stage).backgroundColor}` });
        clone.insertBefore(bg, clone.firstChild);
        clone.setAttribute("xmlns", NS);
        const blob = new Blob([new XMLSerializer().serializeToString(clone)], { type: "image/svg+xml" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        const suffix = ifType ? "-" + ifType.replace(/[^A-Za-z0-9_-]+/g, "_") : "";
        a.download = `${root.dataset.firewall || "firewall"}-${view}-${fam}${suffix}.svg`;
        document.body.appendChild(a);
        a.click();
        setTimeout(() => {
            URL.revokeObjectURL(a.href);
            a.remove();
        }, 0);
    }

    tabs.forEach(t => t.addEventListener("click", () => {
        view = t.dataset.view;
        render();
    }));
    famBtns.forEach(b => b.addEventListener("click", () => {
        fam = b.dataset.fam;
        render();
    }));
    if (anim) {
        anim.addEventListener("change", applyAnim);
    }
    // Fit to width (default) scales a wide picture down to the stage; off
    // draws it at full size in a scrolling stage. Remembered per browser.
    const fit = document.getElementById("viz-fit");
    if (fit) {
        const stageBox = stage.closest(".viz-stage");
        const applyFit = () => stageBox.classList.toggle("actual", !fit.checked);
        try {
            fit.checked = localStorage.getItem("viz-fit") !== "off";
        } catch (e) {
            // storage unavailable: default on
        }
        applyFit();
        fit.addEventListener("change", () => {
            applyFit();
            try {
                localStorage.setItem("viz-fit", fit.checked ? "on" : "off");
            } catch (e) {
                // not remembered
            }
        });
    }
    if (dl) {
        dl.addEventListener("click", downloadSvg);
    }
    const pr = document.getElementById("viz-print");
    if (pr) {
        pr.addEventListener("click", () => window.print());
    }
    document.addEventListener("keydown", ev => {
        if (ev.key === "Escape") {
            blank();
        }
    });

    // Log hits overlay: fetched when a window is picked, dropped on "Off".
    // A slow or failing Graylog only affects the status line.
    const hitsSel = document.getElementById("viz-hits");
    const hitsStatus = document.getElementById("viz-hits-status");
    function setHitsStatus(text, cls) {
        if (hitsStatus) {
            hitsStatus.textContent = text;
            hitsStatus.className = "small " + (cls || "muted");
        }
    }
    function loadHits() {
        const range = hitsSel.value;
        if (!range) {
            HITS = null;
            setHitsStatus("");
            render();
            return;
        }
        setHitsStatus("Loading log hits from Graylog…");
        hitsSel.disabled = true;
        fetch(`${root.dataset.urlHits}?range=${encodeURIComponent(range)}`, {
            credentials: "same-origin",
            headers: { Accept: "application/json" },
        })
            .then(resp => resp.json().then(data => ({ ok: resp.ok, data: data })))
            .then(res => {
                if (hitsSel.value !== range) {
                    return;
                }
                if (!res.ok || res.data.error) {
                    HITS = null;
                    setHitsStatus(res.data.error || "Could not load log hits.", "viz-warn");
                } else {
                    HITS = res.data;
                    setHitsStatus(`${fmtHits(HITS.total)} logged hits in the last ${HITS.label} · source ${HITS.source}` +
                        (HITS.zones_note ? ` · ${HITS.zones_note}` : ""));
                }
                render();
            })
            .catch(() => {
                HITS = null;
                setHitsStatus("Could not load log hits (signed out, or the server did not answer).", "viz-warn");
                render();
            })
            .finally(() => {
                hitsSel.disabled = false;
            });
    }
    if (hitsSel && root.dataset.urlHits) {
        hitsSel.addEventListener("change", loadHits);
    }

    const m = /^#(flow|map|zones|sankey)(?:-(ipv4|ipv6))?(?:~(.+))?$/.exec(location.hash);
    if (m) {
        view = m[1];
        fam = m[2] || fam;
        let t = null;
        try {
            t = m[3] ? decodeURIComponent(m[3]) : null;
        } catch (e) {
            t = null;
        }
        ifType = t && typeInfo[t] ? t : null;
    }
    render();
})();
