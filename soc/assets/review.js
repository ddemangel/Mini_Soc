"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const { report: r, cases } = JSON.parse($("data").textContent);
  const A = r.baseline,
    B = r.candidate,
    n = r.input,
    d = r.changes;
  const keys = ["new", "released", "both", "clear"];
  const colors = { new: "#f27556", released: "#25ae9a", both: "#7565da", clear: "#dbe3f1" };
  const labels = {
    title: ["SSH policy review", "Impact de la règle SSH"],
    sample: ["Synthetic data", "Données fictives"],
    real: ["Local review", "Analyse locale"],
    offline: ["Offline", "Hors ligne"],
    print: ["Print", "Imprimer"],
    movement: ["Accepted logins", "Connexions acceptées"],
    policies: ["Policy comparison", "Comparaison des règles"],
    baseline: ["Baseline", "Référence"],
    candidate: ["Candidate", "Proposition"],
    inside: ["Inside block", "Dans la fenêtre"],
    outside: ["Outside", "Hors fenêtre"],
    new: ["Newly affected", "Entrées"],
    released: ["Released", "Sorties"],
    both: ["In both", "Les deux"],
    clear: ["In neither", "Aucune"],
    all: ["All events", "Tous les cas"],
    gate: ["Gate", "Contrôle"],
    off: ["Off", "Inactif"],
    priority: ["Protected only", "Comptes protégés"],
    protected: ["Protected", "Protégé"],
    evidence: ["Event review", "Détail des connexions"],
    methods: ["Counted methods", "Méthodes comptées"],
    threshold: ["Failure threshold", "Seuil d’échecs"],
    lookback: ["Lookback", "Fenêtre d’analyse"],
    duration: ["Block duration", "Durée du blocage"],
    windows: ["Simulated blocks", "Blocages simulés"],
    failures_inside: ["Later failures inside", "Échecs pendant le blocage"],
    accepted_inside: ["Accepted inside", "Succès pendant le blocage"],
    download: ["Save test case ↓", "Exporter le test ↓"],
    coverage: ["Input quality", "Qualité des données"],
    caveat: [
      "A simulated overlap calls for review. A successful login alone cannot establish legitimacy or compromise.",
      "Un chevauchement simulé mérite vérification. Un succès seul ne prouve ni la légitimité de l’accès ni une compromission.",
    ],
    privacy: [
      "Reports omit account names, IPs, hosts, paths and absolute event times. Review timing patterns before sharing. Only the displayed event is detailed in print.",
      "Les noms de comptes, IP, hôtes, chemins et dates des événements sont omis. Vérifiez les rythmes d’activité avant partage. Seul l’événement sélectionné est détaillé à l’impression.",
    ],
    stream: ["Pair", "Paire"],
    ok: ["Accepted", "Acceptée"],
    fail: ["Failure", "Échec"],
    nohit: ["Outside the block", "Hors fenêtre"],
    hit: ["Inside the block", "Dans la fenêtre"],
    same: [
      "The triggering failures used the same account as this login.",
      "Les échecs à l’origine du blocage concernent le compte qui s’est connecté.",
    ],
    mixed: [
      "The trigger includes this account and others. Check for a shared address.",
      "Ce compte et d’autres ont contribué au blocage. Vérifiez si l’adresse est partagée.",
    ],
    other: [
      "The triggering failures used other account names. Check for a shared address.",
      "Les échecs à l’origine du blocage concernent d’autres identifiants. Vérifiez si l’adresse est partagée.",
    ],
    none: [
      "No active block at the time of this login under either policy.",
      "Aucune des deux règles ne simule de blocage au moment de ce succès.",
    ],
    noevents: ["No examples for this filter.", "Aucun exemple pour ce filtre."],
    reset: ["Show all", "Tout afficher"],
    most: ["Latest 12 failures", "12 derniers échecs"],
    tie: [
      "Ordering uncertain. A failure has the same timestamp.",
      "Ordre incertain. Un échec est horodaté au même instant.",
    ],
    long: ["History exceeds the test limit.", "Historique trop long pour un test."],
    rejected: ["Rejected lines", "Lignes rejetées"],
    oversize: ["Oversized lines", "Lignes trop longues"],
    empty_inputs: ["Files without SSH", "Fichiers sans SSH"],
    tied_accepts: ["Tied login times", "Succès simultanés à un échec"],
    no_accepts: ["No accepted logins", "Aucun succès"],
    no_failures: ["No failures", "Aucun échec"],
    missing_protected: ["Unobserved protected accounts", "Comptes protégés non observés"],
    implicit_year: ["Assumed year", "Année par défaut"],
    implicit_zone: ["Assumed UTC", "UTC par défaut"],
    lines: ["Input lines", "Lignes lues"],
    failed: ["Failures", "Échecs"],
    accepted: ["Accepted", "Succès"],
    unrelated: ["Unrelated / unrecognized", "Autres ou non reconnues"],
    excluded: ["Excluded SSH", "SSH exclus"],
    inferred_year: ["Year supplied", "Année complétée"],
    inferred_zone: ["Offset supplied", "Fuseau complété"],
    web_markers: ["HTTP markers", "Marqueurs HTTP"],
    protected_seen: ["Protected observed", "Comptes protégés vus"],
    files: ["Inputs", "Entrées"],
    streams: ["Host / source pairs", "Paires hôte / IP"],
    incomplete: ["Check input quality", "Vérifiez les données"],
    demoShort: ["Demo", "Démo"],
    total: ["Net change", "Écart net"],
    allMethods: ["All", "Toutes"],
    warn: ["Review", "À vérifier"],
    pass: ["Passed", "Validé"],
    unknown: ["Insufficient evidence", "Données insuffisantes"],
  };
  let lang = document.documentElement.lang;
  const t = (key) => labels[key][lang === "fr" ? 1 : 0];
  const tr = (en, fr) => (lang === "fr" ? fr : en);
  const number = (value) => value.toLocaleString(lang);
  const fmt = (s) => (s % 3600 === 0 ? s / 3600 + " h" : s % 60 === 0 ? s / 60 + " min" : s + " s");
  const seconds = (us) => (us / 1e6).toLocaleString(lang, { maximumFractionDigits: 6 }) + " s";
  const name = (key) => (key === "a" ? t("baseline") : t("candidate"));
  let category = keys.find((k) => d[k]) || "all",
    selected = null;
  const node = (tag, text, cls = "") => {
    const el = document.createElement(tag);
    if (text !== null) el.textContent = text;
    if (cls) el.className = cls;
    return el;
  };
  const dot = () => node("i", null, "dot");
  const save = (file, obj) => {
    const a = node("a", null);
    a.download = file;
    a.href = URL.createObjectURL(
      new Blob([JSON.stringify(obj, null, 2) + "\n"], { type: "application/json" }),
    );
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  };
  const svg = (tag, attrs) => {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    return el;
  };

  function flows() {
    // All four ribbons use the same linear scale. Their ends partition each policy.
    const chart = $("chart");
    chart.replaceChildren();
    const diff = B.accepted_inside - A.accepted_inside;
    $("delta").textContent = t("total") + " " + (diff > 0 ? "+" : "") + number(diff);
    for (const [id, label, policy] of [
      ["left", "a", A],
      ["right", "b", B],
    ]) {
      const col = $(id);
      col.replaceChildren(node("small", name(label)));
      for (const [count, key] of [
        [policy.accepted_inside, "inside"],
        [n.accepted - policy.accepted_inside, "outside"],
      ]) {
        const part = node("div", null);
        part.append(node("b", number(count)), node("span", t(key)));
        col.append(part);
      }
    }
    const scale = 134 / Math.max(1, n.accepted),
      gap = 26;
    function positions(list) {
      let y = 0;
      const result = {};
      list.forEach((k, i) => {
        if (i === 2) y += gap;
        result[k] = y;
        y += scale * d[k];
      });
      return result;
    }
    const left = positions(["both", "released", "new", "clear"]);
    const right = positions(["both", "new", "released", "clear"]);
    for (const k of ["clear", "both", "released", "new"]) {
      if (!d[k]) continue;
      const y = left[k],
        z = right[k],
        h = scale * d[k];
      const path =
        "M 6 " +
        y +
        " C 185 " +
        y +
        " 215 " +
        z +
        " 394 " +
        z +
        " v " +
        h +
        " C 215 " +
        (z + h) +
        " 185 " +
        (y + h) +
        " 6 " +
        (y + h) +
        " Z";
      const part = svg("g", { fill: colors[k] });
      part.append(svg("path", { d: path, opacity: k === "clear" ? ".72" : ".86" }));
      for (const [x, v] of [
        [0, y],
        [393, z],
      ])
        part.append(svg("rect", { x, y: v, width: 7, height: h }));
      const title = svg("title", {});
      title.textContent = t(k) + " · " + number(d[k]);
      part.append(title);
      part.style.cursor = "pointer";
      part.onclick = () => filter(k);
      chart.append(part);
    }
    chart.setAttribute("aria-label", keys.map((k) => t(k) + " " + number(d[k])).join(", "));
    $("legend").replaceChildren();
    $("category").replaceChildren();
    for (const k of ["all", ...keys]) {
      const option = node("option", t(k));
      option.value = k;
      $("category").append(option);
      if (k === "all") continue;
      const button = node("button", null, k);
      const label = node("span", null, "label");
      label.append(dot(), node("span", t(k)));
      button.append(label, node("strong", number(d[k])));
      button.onclick = () => filter(k);
      $("legend").append(button);
    }
  }

  function matrix() {
    const table = $("policies");
    table.replaceChildren();
    const row = (cells, tag = "td") => {
      const tr = node("tr", null);
      for (const value of cells) tr.append(node(tag, value));
      table.append(tr);
    };
    row(["", name("a"), name("b")], "th");
    const a = A.policy,
      b = B.policy;
    row([t("threshold"), a.maxretry, b.maxretry]);
    row([t("lookback"), fmt(a.findtime), fmt(b.findtime)]);
    row([t("duration"), fmt(a.bantime), fmt(b.bantime)]);
    for (const k of ["windows", "failures_inside", "accepted_inside"])
      row([t(k), number(A[k]), number(B[k])]);
    $("method-list").replaceChildren();
    for (const [key, p] of [
      ["a", a],
      ["b", b],
    ])
      $("method-list").append(node("div", name(key) + " · " + p.methods.join(", ")));
    $("methods").open = [...a.methods].sort().join() !== [...b.methods].sort().join();
  }

  function show(example) {
    selected = example.ref;
    for (const button of $("events").children)
      button.setAttribute("aria-pressed", button.dataset.ref === selected);
    const box = $("detail");
    const head = node("div", null, "summary");
    head.append(
      node(
        "h3",
        example.ref +
          " · " +
          (lang === "fr"
            ? {
                new: "Nouvel impact",
                released: "Hors de la fenêtre B",
                both: "Dans les deux fenêtres",
                clear: "Hors des deux fenêtres",
              }[example.category]
            : t(example.category)) +
          " · " +
          example.method,
      ),
    );
    if (example.case) {
      const download = node("button", t("download"), "download");
      download.onclick = () => save(example.case, cases[example.case]);
      head.append(download);
    }
    const signal = example.b || example.a;
    let message = t(signal ? signal.relation : "none");
    if (signal && example.a && example.b) message = name("b") + " · " + message;
    if (example.tied) message += " " + t("tie");
    if (example.truncated) message += " " + t("long");
    box.replaceChildren(head, node("p", message));
    if (example.more) {
      const earlier = ["a", "b"].filter(
        (k) => example[k] && !example.recent_ids.includes(example[k].trigger),
      );
      const info = earlier.map((k) => name(k) + " −" + seconds(example[k].trigger_ago_us));
      box.append(node("small", [t("most"), ...info].join(" · ")));
    }
    const trace = node("div", null, "trace");
    for (const [i, [us, method]] of example.recent.entries()) {
      const hits = ["a", "b"].filter((k) => example[k] && example[k].trigger === example.recent_ids[i]);
      const cell = node("div", null, "step" + (hits.length ? " hit" : ""));
      cell.title = method;
      cell.append(
        node("b", "−" + seconds(us)),
        node(
          "span",
          hits.length
            ? tr("Block ", "Blocage ") + hits.map((k) => k.toUpperCase()).join("+")
            : t("fail"),
        ),
      );
      trace.append(cell);
    }
    const last = node("div", null, "step ok");
    last.append(node("b", "0 s"), node("span", t("ok")));
    trace.append(last);
    const end = node("div", null, "end");
    for (const key of ["a", "b"]) {
      const hit = example[key];
      const status = node("div", null, "status " + (hit ? "over" : "free"));
      status.append(
        node("b", key.toUpperCase() + " · " + name(key)),
        node("span", t(hit ? "hit" : "nohit")),
      );
      end.append(status);
    }
    box.append(trace, end);
    trace.scrollLeft = trace.scrollWidth;
  }

  function filter(key, keep = false) {
    category = key;
    $("category").value = key;
    for (const button of $("legend").children)
      button.setAttribute("aria-pressed", button.className === key);
    const priority = $("protected").checked;
    const visible = r.examples.filter(
      (e) => (key === "all" || e.category === key) && (!priority || e.protected),
    );
    const pool = priority ? r.protected : d;
    const total = key === "all" ? Object.values(pool).reduce((a, b) => a + b, 0) : pool[key];
    $("total").textContent =
      visible.length === total ? number(total) : visible.length + " / " + number(total);
    $("sample").textContent = tr(
      "Up to " +
        r.sample_limit +
        " examples per group, protected accounts first. " +
        r.case_count +
        " of " +
        d.new +
        " new overlaps exported as tests. Times are relative to the accepted login.",
      "Jusqu’à " +
        r.sample_limit +
        " exemples par groupe, comptes protégés en premier. " +
        r.case_count +
        " sur " +
        d.new +
        " nouveaux cas exportés en tests. Temps relatifs au succès.",
    );
    $("events").replaceChildren();
    if (!keep) $("events").scrollTo(0, 0);
    for (const item of visible) {
      const button = node("button", null, "item " + item.category);
      const text = node("div", null),
        title = node("div", null, "label");
      title.append(dot(), node("b", item.ref));
      if (item.protected) title.append(node("em", t("protected"), "star"));
      text.append(
        title,
        node("small", t("stream") + " " + String(item.stream).padStart(2, "0") + " · " + item.method),
      );
      button.dataset.ref = item.ref;
      button.append(text, node("span", "›"));
      button.onclick = () => show(item);
      $("events").append(button);
    }
    if (!visible.length) {
      $("events").append(node("div", t("noevents"), "empty"));
      const reset = node("button", t("reset"), "link");
      reset.onclick = () => {
        $("protected").checked = false;
        filter("all");
      };
      $("detail").replaceChildren(reset);
    } else show((keep && visible.find((item) => item.ref === selected)) || visible[0]);
  }

  function render() {
    document.documentElement.lang = lang;
    document.body.classList.toggle("demo", r.demo);
    document.title = t("title") + " · MiniSOC Replay";
    for (const el of document.querySelectorAll("[data-i]")) el.textContent = t(el.dataset.i);
    for (const code of ["en", "fr"]) $(code).setAttribute("aria-pressed", code === lang);
    $("mode").textContent = t(r.demo ? "sample" : "real");
    $("print").setAttribute("aria-label", t("print"));
    $("category").setAttribute("aria-label", t("evidence"));
    $("json").setAttribute("aria-label", tr("Download report JSON", "Télécharger le rapport JSON"));
    $("subtitle").textContent = tr(
      number(n.accepted) +
        " accepted logins · " +
        number(n.failed) +
        " failures · " +
        number(n.streams) +
        " host/source pairs",
      number(n.accepted) +
        " connexions acceptées · " +
        number(n.failed) +
        " échecs · " +
        number(n.streams) +
        " paires hôte / IP",
    );

    const priority = r.protected.new;
    $("focus").textContent = priority
      ? tr("Protected logins newly affected", "Accès prioritaires à vérifier") +
        " · " +
        number(priority) +
        " ↓"
      : t("new") + " · " + number(d.new) + " ↓";
    $("focus").className = d.new ? "" : "calm";
    $("warning").hidden = !r.warnings.length;
    $("warning").textContent = t("incomplete") + " · " + r.warnings.map(t).join(" · ");
    $("counts").replaceChildren();
    for (const key of [
      "files",
      "lines",
      "failed",
      "accepted",
      "excluded",
      "unrelated",
      "rejected",
      "oversize",
      "inferred_year",
      "inferred_zone",
      "tied_accepts",
      "protected_seen",
      "web_markers",
      "empty_inputs",
    ]) {
      const cell = node("div", null);
      let value = number(n[key]);
      if (key === "protected_seen") value += " / " + number(n.protected_requested);
      if (key === "inferred_year" && n.year) value += " (" + n.year + ")";
      if (key === "inferred_zone" && n.offset) value += " (" + n.offset + ")";
      cell.append(node("span", t(key)), node("b", value));
      $("counts").append(cell);
    }
    const gate =
      r.gate === "off" ? t("off") : t(r.gate) + " · " + t(["pass", "warn", "", "unknown"][r.exit_code]);
    $("stats").textContent =
      number(n.lines) + " " + t("lines").toLowerCase() + " · " + t("gate") + " · " + gate;
    $("version").textContent = "MiniSOC Replay v" + r.version;
    flows();
    matrix();
    filter(category, true);
  }
  $("en").onclick = () => {
    lang = "en";
    render();
  };
  $("fr").onclick = () => {
    lang = "fr";
    render();
  };
  $("print").onclick = () => window.print();
  $("json").onclick = () => save("report.json", r);
  $("focus").onclick = () => {
    $("protected").checked = !!r.protected.new;
    filter("new");
    $("evidence").scrollIntoView({ block: "start" });
  };
  $("category").onchange = (event) => filter(event.target.value);
  $("protected").onchange = () => filter(category);
  render();
})();
