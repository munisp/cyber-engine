"use strict";
const $ = (s) => document.querySelector(s),
  page = $("#screen"),
  nav = $("nav"),
  user = $("#user");
const esc = (x) =>
  String(x ?? "—").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
const when = (t) => (t ? new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC" : "—");
const money = (n) => new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" }).format(n);
const badge = (x) => '<span class="badge ' + esc(x) + '">' + esc(x) + "</span>";
const metric = (key, n, sub, hero = false) =>
  '<article class="' +
  (hero ? "hero" : "") +
  '"><small>' +
  esc(key) +
  '</small><div class="num">' +
  esc(n) +
  "</div><small>" +
  esc(sub) +
  "</small></article>";
const table = (titles, rows) =>
  '<div class="scroll"><table><thead><tr>' +
  titles.map((x) => "<th>" + esc(x) + "</th>").join("") +
  "</tr></thead><tbody>" +
  rows.map((r) => "<tr>" + r.map((v) => "<td>" + v + "</td>").join("") + "</tr>").join("") +
  "</tbody></table></div>";
const btn = (label, op, id = "", primary = false) =>
  '<button data-op="' +
  op +
  '" data-id="' +
  esc(id) +
  '" class="' +
  (primary ? "primary" : "") +
  '">' +
  esc(label) +
  "</button>";
const num = (name, label, n, max = 100000000, min = 0) =>
  "<label>" +
  esc(label) +
  '<input required type="number" min="' +
  min +
  '" max="' +
  max +
  '" name="' +
  name +
  '" value="' +
  n +
  '"></label>';
let session,
  tenant,
  role,
  view,
  doc,
  members,
  seq = 0;
function error(e) {
  if (page.textContent === "Loading…") page.textContent = "No data displayed.";
  $("#status").textContent = e.message;
  window.scrollTo(0, 0);
}
async function call(op, data = {}, t = tenant) {
  const res = await fetch("/desk", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF": session.csrf },
    body: JSON.stringify({ op, tenant: t || "", data }),
  });
  if (!res.ok) {
    if (res.status === 401 && session.stage === "active") location.replace("/");
    throw Error(
      {
        401: "Code rejected or expired. Sign in again if needed.",
        403: "Access denied. Check your current assignment.",
        409: "The evidence or assignment changed. Refresh and review it again.",
        429: "Too many requests. Try again later.",
      }[res.status] || "Unable to complete the request. Check the scope, time limits and service status.",
    );
  }
  const r = await res.json();
  if (r.tenant && r.tenant !== t) throw Error("Organization mismatch");
  return r.data;
}
function heading(title, note) {
  return (
    '<div class="kicker">' +
    esc(tenant) +
    " · " +
    esc(role) +
    "</div><h1>" +
    esc(title) +
    '</h1><p class="muted">' +
    esc(note) +
    "</p>"
  );
}
function bars(entries) {
  return entries
    .map(
      ([label, v]) =>
        '<div class="bar"><span>' +
        esc(label) +
        '</span><progress max="100" value="' +
        (v ?? 0) +
        '"></progress><b>' +
        esc(v) +
        "</b></div>",
    )
    .join("");
}
function overview() {
  const s = doc.summary,
    b = doc.benchmark;
  return (
    heading(
      "Security posture",
      doc.service +
        " · " +
        doc.state +
        " · " +
        new Set(doc.controls.map((i) => i.control)).size +
        " of " +
        doc.library.length +
        " policies in scope · As of " +
        when(doc.as_of),
    ) +
    '<div class="grid">' +
    metric("Evidence score", s.score ?? "Withheld", s.confidence + " evidence", true) +
    metric(
      "Coverage",
      s.coverage == null ? "—" : s.coverage + "%",
      s.measured + " of " + s.total + " checks measured",
    ) +
    metric(
      "Failed checks",
      doc.counts.fail,
      doc.counts.unknown + " unknown · " + doc.counts.deferred + " deferred",
    ) +
    metric("Awaiting review", doc.awaiting_review, doc.overdue + " overdue cases") +
    "</div>" +
    '<div class="two"><article><h2>Control performance</h2><small>Points out of 100 · Dimension weights shown</small>' +
    bars(Object.entries(s.dimensions).map(([k, v]) => [k + " · " + v.weight + "%", v.points])) +
    "<small>High-criticality assets count twice. Only passing checks earn points. At least 80% coverage and evidence in every dimension are required.</small></article>" +
    "<article><h2>Assessment history</h2><small>Last 12 evaluations in this enrollment</small>" +
    (doc.trend.length
      ? table(
          ["Run", "Evaluated", "Score", "Coverage"],
          doc.trend
            .slice()
            .reverse()
            .map((r) => [r.run, when(r.at), esc(r.score), r.coverage + "%"]),
        )
      : "<p>No evaluated plan yet.</p>") +
    "</article></div>" +
    '<section><div class="flex spread"><h2>Priority review</h2>' +
    btn("Risk register", "nav", "Risks") +
    "</div>" +
    riskTable(doc.controls.filter((i) => i.case).slice(0, 5)) +
    "</section>" +
    "<section><h2>Industry comparison · Synthetic</h2>" +
    (b
      ? "<p>" +
        esc(b.sector) +
        " · " +
        b.size +
        " fictional peers · Median " +
        b.median +
        " · Difference " +
        b.difference +
        " points</p>"
      : "<p>Unavailable. Requires the complete default portfolio and sufficient evidence.</p>") +
    "<small>Demonstration data only. No customer records or real industry norms.</small></section>" +
    "<section><h2>Capability coverage</h2>" +
    table(
      ["Capability", "Pass", "Fail", "Unknown", "Deferred"],
      Object.entries(doc.domains).map(([k, v]) => [
        esc(k),
        ...(Object.keys(v).length
          ? ["pass", "fail", "unknown", "deferred"].map((i) => v[i] || 0)
          : ["No checks", "—", "—", "—"]),
      ]),
    ) +
    "</section>"
  );
}
function riskTable(items) {
  return items.length
    ? table(
        ["Control & asset", "Result", "Owner", "Due"],
        items.map((i) => [
          "<b>" + esc(i.label) + "</b><small>" + esc(i.asset) + "</small>",
          badge(i.result),
          esc(i.owner),
          when(i.due),
        ]),
      )
    : "<p>No open cases in this scope.</p>";
}
function risks() {
  return (
    heading("Risk register", "Ordered by priority and due date. Owners come from the asset register.") +
    '<label>Show <select id="filter"><option value="">All checks</option>' +
    ["fail", "unknown", "deferred", "pass"].map((x) => "<option>" + x + "</option>").join("") +
    "</select></label>" +
    doc.controls
      .map((i, n) => {
        const a = i.advice;
        const action =
          role === "analyst" && i.state === "open"
            ? "ack"
            : role === "reviewer" && i.result === "pass" && i.state === "acknowledged"
              ? "verify"
              : role === "owner" && i.state === "verified" && i.result === "pass"
                ? "close"
                : "";
        return (
          '<details data-result="' +
          i.result +
          '"><summary>' +
          badge(i.result) +
          " <b>" +
          esc(i.label) +
          "</b> · " +
          esc(i.asset) +
          " · " +
          esc(i.owner) +
          " " +
          (i.priority ? " · P" + i.priority : "") +
          "</summary>" +
          "<p>" +
          esc(i.action) +
          "</p><p>" +
          esc(i.provider) +
          " · " +
          esc(i.reason) +
          " · Observed " +
          when(i.observed_at) +
          "</p>" +
          (a
            ? "<article><b>Analyst aid · " +
              esc(a.label) +
              "</b><p>" +
              esc(a.guidance) +
              "</p><small>" +
              esc(a.factors.join(", ")) +
              " · " +
              a.votes +
              " of 3 synthetic neighbors · Advisory only</small></article>"
            : "") +
          "<small>Evidence reference " +
          esc(i.report_ref || i.evidence) +
          "</small>" +
          (i.case ? "<p>" + esc(i.state) + " · Due " + when(i.due) + "</p>" : "") +
          (action && i.evidence
            ? btn(
                { ack: "Acknowledge", verify: "Verify evidence", close: "Close case" }[action],
                action,
                n,
                true,
              )
            : "") +
          "</details>"
        );
      })
      .join("")
  );
}
function controls() {
  return (
    heading("Control library", "Partial reference mappings guide review. They do not establish compliance.") +
    Object.entries(doc.references)
      .map(
        ([p, refs]) =>
          "<details><summary><b>" +
          esc(p) +
          "</b> · " +
          Object.keys(refs).length +
          " references</summary>" +
          table(
            ["Reference", "Pass", "Fail", "Unknown", "Deferred", "Unscoped"],
            Object.entries(refs).map(([k, v]) => [
              esc(k),
              ...["pass", "fail", "unknown", "deferred", "unscoped"].map((n) => v[n] || 0),
            ]),
          ) +
          "</details>",
      )
      .join("") +
    "<section><h2>Evidence requirements</h2>" +
    table(
      ["Control", "Source", "Max age", "Review procedure"],
      doc.library.map((i) => [
        esc(i.label) + "<small>" + esc(i.capability) + "</small>",
        esc(i.provider),
        i.max_age / 60 + " min",
        esc(i.review) +
          "<small>" +
          Object.entries(i.references)
            .map(([k, v]) => esc(k + " " + v))
            .join(" · ") +
          "</small>",
      ]),
    ) +
    "</section>"
  );
}
function plan() {
  let buttons = doc.enrollment
    ? "<section><p>" +
      esc(doc.state) +
      " · Expires " +
      when(doc.expires) +
      '</p><div class="flex">' +
      (doc.state === "active"
        ? btn("Evaluate now", "run") + btn("Pause", "pause")
        : btn("Resume", "resume")) +
      btn("Revoke", "revoke") +
      "</div></section>"
    : '<form id="plan"><section><h2>Choose authorized controls and assets</h2><p>No selections by default. Only existing evidence is evaluated.</p>' +
      doc.library
        .flatMap((i) =>
          i.assets.map(
            (a) =>
              '<label><input type="checkbox" name="pair" value="' +
              esc(i.control + "|" + a) +
              '">' +
              esc(i.label) +
              " · " +
              esc(a) +
              "</label>",
          ),
        )
        .join("") +
      "</section><section>" +
      num("minutes", "Evaluate every (minutes)", 5, 10, 1) +
      num("hours", "Authorization duration (hours)", 1, 12, 1) +
      '<button class="primary">Authorize plan</button></section></form>';
  return (
    heading("Assessment scope", "Authorization is time-limited and per organization. No customer access.") +
    buttons
  );
}
function access() {
  return (
    heading(
      "Stakeholder onboarding",
      "Administrator nomination → independent owner approval → member acceptance in a fresh session.",
    ) +
    members
      .map((m, n) => {
        let actions = "";
        if (role === "admin" && !["active", "invited", "approved"].includes(m.state))
          actions =
            '<form id="invite-' +
            n +
            '"><div class="two">' +
            capNames
              .map(
                (k, j) =>
                  '<label><input type="checkbox" name="cap" value="' + (j + 1) + '">' + esc(k) + "</label>",
              )
              .join("") +
            "</div>" +
            num("minutes", "Access duration (minutes)", 60, 720, 5) +
            '<button class="primary">Invite</button></form>';
        if (role === "owner" && m.state === "invited") actions += btn("Approve", "approve", n, true);
        if (role === "stakeholder" && m.state === "approved")
          actions += btn("Accept", "accept", n, true) + btn("Decline", "decline", n);
        if (["admin", "owner"].includes(role) && ["active", "invited", "approved"].includes(m.state))
          actions += btn("Withdraw", "withdraw", n);
        return (
          "<section><h2>" +
          esc(m.subject) +
          " " +
          badge(m.state) +
          "</h2><p>" +
          esc(m.capabilities.map((k) => capNames[k - 1]).join(", ") || "No assignments") +
          " · Expires " +
          when(m.expires) +
          "</p>" +
          actions +
          "</section>"
        );
      })
      .join("")
  );
}
function impact() {
  const x = doc.scenario?.inputs || {},
    v = doc.scenario?.estimate;
  return (
    heading(
      "Business impact",
      "Single annual outage scenario in USD. Owner assumptions are independent of the posture score.",
    ) +
    (v
      ? '<div class="grid">' +
        Object.entries(v)
          .map(([k, n]) => metric(k.replaceAll("_", " "), money(n), "Scenario estimate"))
          .join("") +
        "</div>"
      : "<p>No assumptions recorded for this enrollment.</p>") +
    (role === "owner" && doc.state === "active"
      ? '<section><form id="loss">' +
        [
          ["hourly_usd", "Downtime cost per hour", 1000],
          ["downtime_hours", "Downtime hours", 8, 8760, 1],
          ["recovery_usd", "Recovery cost", 2000],
          ["before_percent", "Annual probability before (%)", 20, 100],
          ["after_percent", "Annual probability after (%)", 10, 100],
          ["annual_cost_usd", "Annual control cost", 500],
        ]
          .map(([k, l, n, max, min]) => num(k, l, x[k] ?? n, max, min))
          .join("") +
        '<button class="primary">Save scenario</button></form></section>'
      : "")
  );
}
function report() {
  let r = doc.report;
  return (
    heading(
      "Executive assurance report",
      "Historical snapshot · Synthetic staging · Release held · Customer acceptance pending",
    ) +
    (r
      ? "<section><h2>" +
        esc(tenant) +
        " · Evaluation " +
        r.generation +
        "</h2><small>Compiled " +
        when(r.as_of) +
        '</small><div class="grid">' +
        metric("Score", r.summary.score ?? "Withheld", r.summary.confidence) +
        metric("Coverage", r.summary.coverage + "%", r.counts.unknown + " unknown") +
        metric("Failed", r.counts.fail, r.counts.pass + " passed") +
        metric("Overdue", r.overdue, r.awaiting_review + " awaiting review") +
        "</div>" +
        "<h2>Priority actions</h2>" +
        table(
          ["Area", "Owner", "Action", "Due"],
          r.actions.map((i) => [esc(i.label), esc(i.owner), esc(i.action), when(i.due)]),
        ) +
        "<p>Scope is limited to selected checks. Missing evidence earns no points. This report cannot authorize production.</p><small>Audit receipt " +
        esc(r.receipt) +
        "</small></section>" +
        btn("Print or save PDF", "print")
      : "<p>Waiting for a completed evaluation and the reporting worker.</p>")
  );
}
let agentRows = [];
function agentView() {
  return heading("AI agent assurance",
    "Review signed observations before releasing local counts. This workspace cannot execute agent tools.") +
    (agentRows.length ? agentRows.map((r, i) => {
      const rows = Object.entries(r.results);
      const canReview = role === "reviewer" && r.reason === "awaiting_review";
      return "<section><h2>" + esc(r.asset) + " · " + badge(r.result) + "</h2><p>" +
        (r.allowed ? "Local reads allowed" : "Local reads blocked") + " · " +
        esc(r.reason.replaceAll("_", " ")) + "</p>" +
        (r.valid_until ? "<p>Evidence valid until " + esc(new Date(r.valid_until * 1000).toISOString()) +
          "</p>" : "") +
        (rows.length ? "<p>ClawSecure extract · " + esc(r.clearance) +
          " · " + esc(r.runs) + " reported runs</p><p>Requested access · " + esc(r.tools.join(", ")) + "</p>" +
          "<p>Per-run limits · " + esc(r.limits.max_tool_calls) + " calls · " +
          esc(r.limits.max_tokens) + " tokens · delegation depth " + esc(r.limits.max_depth) +
          "</p><p>Local read budget · " + esc(r.limits.read_limit) + "</p>" +
          "<details><summary>Evidence fingerprints</summary>" +
          table(["Record", "Digest"], [["Skill identifier", r.skill], ["Approved artifact", r.baseline],
            ["Observed artifact", r.artifact], ["Approved tool manifest", r.manifest],
            ["Observed tool manifest", r.reported_manifest], ["Observation receipt", r.observation]]
            .map(([label, val]) => [label, esc(val)])) + "</details>" +
          (r.channel ? "<p>Independent review · " + esc(r.channel) + "</p>" +
            "<details><summary>Model routes · " + esc(r.routes.length) + " reported</summary>" +
            table(["Scope", "Hosting", "Model digest"],
              [["Approved", r.approved_routes], ["Reported", r.routes]].flatMap(([label, entries]) =>
                entries.map(item => [label, esc(item.hosting), esc(item.model_digest)]))) +
            "</details>" : "") +
          (r.incident ? "<p>Review case · " + esc(r.incident) + "</p>" : "") +
          table(["Control", "Evidence"], rows.map(([name, result]) =>
            [esc(name.replaceAll("_", " ")), badge(result)])) : "") +
        (r.queue?.oldest ? "<h3>Earlier evidence to review · " + esc(r.queue.outstanding) +
          "</h3><p>Oldest observation · " + badge(r.queue.oldest.result) + " · " +
          esc(new Date(r.queue.oldest.observed_at * 1000).toISOString()) + "</p><p>" +
          esc(r.queue.oldest.controls.map(k => k.replaceAll("_", " ")).join(", ")) +
          "</p><p>Acknowledgment records review only. Access stays blocked until separate approval.</p>" +
          (role === "reviewer" ? btn("Acknowledge observation", "agent-ack", i) : "") : "") +
        (canReview ? btn("Approve local reads", "agent-approve", i, true) : "") +
        (canReview || (role === "reviewer" && r.allowed) ?
          btn("Deny local reads", "agent-reject", i) : "") +
        (role === "owner" && r.state === "active" ? btn("Revoke enrollment", "agent-revoke", i) : "") +
        "</section>";
    }).join("") : "<section>No AI assets in scope.</section>");
}
let finance, language = "en";
const languages = ["en", "fr", "pt"];
const terms = {
  client_scope: ["Client scope","Périmètre client","Âmbito do cliente"],
  real_sources: ["Source acceptance","Validation des sources","Aceitação das fontes"],
  security_review: ["Independent security review","Revue indépendante","Revisão independente"],
  availability: ["Availability","Disponibilité","Disponibilidade"],
  operations_gate: ["Staffing and escalation","Personnel et escalade","Equipa e escalonamento"],
  continuity: ["Business continuity","Continuité des activités","Continuidade das operações"],
  identity: ["Identity and custody","Identité et garde des clés","Identidade e custódia"],
  distribution: ["Distribution","Distribution","Distribuição"],
  title: ["Financial assurance", "Assurance financière", "Garantia financeira"],
  draft: ["Synthetic evidence · Review draft · Release held", "Données fictives · Projet de revue · Production bloquée", "Dados fictícios · Rascunho para análise · Produção bloqueada"],
  none: ["No active financial mandate", "Aucun mandat financier actif", "Sem autorização financeira ativa"],
  pass: ["Passed", "Réussi", "Aprovado"],
  fail: ["Failed", "Échec", "Falha"],
  unknown: ["Unknown", "Inconnu", "Desconhecido"],
  outstanding: ["Open windows", "Périodes en cours", "Períodos em aberto"],
  prior: ["Open in earlier mandates", "En attente sur mandats antérieurs", "Pendentes em autorizações anteriores"],
  latest: ["Latest window", "Dernière période", "Último período"],
  oldest: ["Oldest open window", "Première période en attente", "Período pendente mais antigo"],
  posted: ["Posting comparison", "Rapprochement des écritures", "Reconciliação de lançamentos"],
  mismatched: ["Different postings", "Écritures différentes", "Lançamentos divergentes"],
  unmatched: ["Unmatched", "Sans correspondance", "Sem correspondência"],
  alerts: ["Threshold flags", "Seuil atteint", "Limite atingido"],
  changes: ["Net difference", "Écart net", "Diferença líquida"],
  risk: ["Annual loss scenario", "Scénario de perte annuelle", "Cenário de perda anual"],
  caution: ["Owner assumptions only. No validated estimate or fraud decision.", "Hypothèses du responsable. Estimation non validée. Aucune décision de fraude.", "Hipóteses do responsável. Estimativa não validada. Sem decisão de fraude."],
  control: ["Control", "Contrôle", "Controlo"],
  original: ["Original", "Initial", "Inicial"],
  current: ["Current", "Actuel", "Atual"],
  owner: ["Responsible team", "Équipe responsable", "Equipa responsável"],
  governance: ["Board and risk register", "Conseil et registre des risques", "Conselho e registo de riscos"],
  risk_management: ["Risk management", "Gestion des risques", "Gestão de riscos"],
  technology_and_third_parties: ["Technology and suppliers", "Technologie et prestataires", "Tecnologia e fornecedores"],
  incident_response: ["Incident response", "Réponse aux incidents", "Resposta a incidentes"],
  resilience: ["Resilience", "Résilience", "Resiliência"],
  payments: ["Settlement", "Règlement", "Liquidação"],
  channels: ["Channel authentication", "Authentification des canaux", "Autenticação de canais"],
  privilege: ["Privileged access", "Accès privilégiés", "Acesso privilegiado"],
  fraud_review: ["Review of alerts", "Examen des alertes", "Revisão de alertas"],
  supplier: ["Supplier withdrawal", "Retrait des accès tiers", "Revogação de acesso de terceiros"],
  response: ["Incident drill", "Exercice de crise", "Exercício de crise"],
  recovery: ["Restore and reconcile", "Restauration et contrôle", "Restauro e reconciliação"],
  cloud_api: ["Cloud and API", "Cloud et API", "Nuvem e API"],
  model: ["Model validation", "Validation du modèle", "Validação do modelo"],
  red: ["Completed red-team exercise", "Exercice red team terminé", "Exercício red team concluído"],
  internal: ["Internal test", "Test interne", "Teste interno"],
  external: ["External test", "Test externe", "Teste externo"],
  security: ["Security", "Sécurité", "Segurança"],
  operations: ["Operations", "Opérations", "Operações"],
  risk_team: ["Risk", "Risques", "Risco"],
  stale: ["Evidence expired", "Preuves expirées", "Evidências expiradas"],
  exercised: ["Exercised", "Testés", "Testados"],
  linked: ["Signal linked", "Signal associé", "Sinal associado"],
  findings: ["Open findings", "Constats ouverts", "Constatações abertas"],
  gaps: ["Delivery gaps across windows", "Lacunes de livraison par période", "Lacunas de entrega por período"],
  earliest: ["Earliest due date", "Échéance la plus proche", "Primeiro prazo"],
  calendar: ["Indicative dates", "Dates indicatives", "Datas indicativas"],
  next: ["Next review", "Prochaine revue", "Próxima revisão"],
  delivery: ["Report delivery", "Envoi du rapport", "Entrega do relatório"],
  central_bank: ["Central bank", "Banque centrale", "Banco central"],
  commission: ["Banking commission", "Commission bancaire", "Comissão bancária"],
  scheduled: ["Scheduled", "Prévu", "Previsto"],
  overdue: ["Overdue", "En retard", "Em atraso"],
  pending: ["Pending", "En attente", "Pendente"],
  recorded: ["Recorded", "Enregistré", "Registado"],
  late: ["Late", "Hors délai", "Fora do prazo"],
  awaiting_review: ["Awaiting independent review", "Revue indépendante requise", "Revisão independente necessária"],
  verified: ["Retest verified", "Résultat vérifié", "Resultado verificado"],
  needs_evidence: ["New evidence required", "Nouvelles preuves requises", "Novas evidências necessárias"],
  closed: ["Closed", "Clôturé", "Encerrado"],
  receipt: ["Receipt", "Reçu", "Recibo"],
  print: ["Print draft", "Imprimer le projet", "Imprimir rascunho"],
  hold: ["Release gates pending", "Conditions de mise en production en attente", "Condições de produção pendentes"],
  warning: ["No filing, certification or production approval. Check licensing, privacy, applicability and model assumptions locally.", "Aucun dépôt, certification ou accord de production. Vérifier les licences, la confidentialité, le périmètre et les hypothèses.", "Sem envio, certificação ou autorização de produção. Rever licenças, privacidade, âmbito e hipóteses."],
};
function financialView(d) {
  const tr = k => esc(terms[k]?.[languages.indexOf(language)] ?? k);
  const options = languages.map((l,i) => '<button data-op="fs-lang" data-id="'+l+'" aria-pressed="'+
    (language===l)+'">'+["English","Français","Português"][i]+'</button>').join(" ");
  let html = '<div lang="'+language+'">'+heading(tr("title"),tr("draft"))+'<div class="flex">'+options+'</div>';
  if (d.state !== "active") return html+'<section>'+tr("none")+'</section></div>';
  const unit = n => new Intl.NumberFormat(language,{style:"currency",currency:d.currency}).format(n);
  const r = d.latest, old = d.oldest;
  html += '<section><h2>'+esc(d.package)+' · '+esc(d.country)+'</h2><p>'+esc(d.institution)+
    (d.tier ? ' · '+d.tier : '')+' · '+when(d.as_of)+' / '+when(d.expires)+'</p>'+
    '<p>'+tr("prior")+' · '+d.prior_outstanding+'</p>'+btn(tr("print"), "print")+
    (role==="owner"?btn("Revoke financial mandate","fs-revoke"):"")+'</section>';
  if (!r) return html+'<section>'+tr("unknown")+'</section></div>';
  const number = k => d.counts[k];
  html += '<div class="grid">'+metric(tr("outstanding"),d.outstanding,d.outstanding+" / "+d.windows,true)+
    ["pass","fail","unknown"].map(k=>metric(tr(k),number(k),tr("latest"))).join("")+'</div>';
  html += '<section><h2>'+tr("risk")+'</h2><h3>'+d.annual_scenario_units.map(unit).join(" – ")+'</h3><p>'+
    unit(d.assumptions.low)+' – '+unit(d.assumptions.high)+' × '+(d.assumptions.likelihood_bps/100)+'%</p><small>'+tr("caution")+'</small></section>';
  const gap = d.receipt_gaps.earliest;
  if (gap) {
    const states = ["overdue","late","pending"];
    html += '<section><h2>'+tr("gaps")+'</h2>'+
      table(states.map(tr), [states.map(k=>d.receipt_gaps.counts[k])])+
      '<p>'+tr("earliest")+' · '+esc(gap.due)+' · '+gap.sequence+'.'+gap.revision+' · '+
      tr(gap.kind)+' · '+tr(gap.recipient)+' · '+tr(gap.state)+'</p></section>';
  }
  function windowPanel(w, label) {
    const s = w.settlement;
    const team = k => ["payments","channels","recovery"].includes(k) ? "operations" :
      ["model","supplier","fraud_review","governance"].includes(k) ? "risk_team" : "security";
    let output = '<section><h2>'+tr(label)+' · '+w.sequence+'.'+w.revision+'</h2><p>'+when(w.observed_at)+' · '+
      tr(w.state)+(w.stale?' · '+tr("stale"):'')+'</p><h3>'+tr("posted")+'</h3>'+
      table(["mismatched","unmatched","alerts","changes"].map(tr),[[s.mismatched,s.unmatched,s.alerts,
        s.complete ? unit(s.net_difference_minor/(d.currency==="XOF"?1:100)) : tr("unknown")]])+
      table(["control","owner","original","current"].map(tr),Object.keys(w.controls).map(k=>
        [tr(k),tr(team(k)),tr(w.original[k]),'<span class="badge '+esc(w.controls[k])+'">'+tr(w.controls[k])+'</span>']));
    if (Object.keys(w.exercises).length) output += table(["control","exercised","linked","findings"].map(tr),
      Object.entries(w.exercises).map(([k,x])=>[tr(k),x.exercised,x.linked,x.findings_open]));
    if (w.calendar.length) output += '<h3>'+tr("calendar")+'</h3>'+table(["control","next","delivery"].map(tr),
      w.calendar.map(x=>[tr(x.kind),esc(x.next_due)+' · '+tr(x.state),x.delivery.map(y=>
        tr(y.recipient)+' · '+esc(y.due)+' · '+tr(y.state)).join("<br>")]));
    output += '<p><small>'+tr("receipt")+' · '+esc(w.receipt)+'</small></p>';
    if (w.receipt===old?.receipt) {
      if (role==="reviewer" && w.state==="awaiting_review") output+=btn("Verify financial evidence","fs-verify","",true);
      if (role==="owner" && w.state==="verified") output+=btn("Close financial window","fs-close","",true);
    }
    return output+'</section>';
  }
  if (old && old.receipt!==r.receipt) html += windowPanel(old,"oldest");
  html += windowPanel(r,"latest");
  if (d.country==="NG") html+='<section><h2>CBN CSAT · '+tr("draft")+'</h2>'+
    table([tr("control"),tr("latest")],Object.entries(d.csat_draft).map(([k,v])=>[tr(k),tr(v)]))+'</section>';
  return html+'<section><h2>'+tr("hold")+' · '+Object.keys(d.gates).length+'</h2><p>'+tr("warning")+
    '</p><ul>'+Object.keys(d.gates).map(k=>'<li>'+tr(k==="operations"?"operations_gate":k)+'</li>').join("")+'</ul></section></div>';
}

let capNames = [];
async function load(next) {
  const id = ++seq;
  view = next;
  page.textContent = "Loading…";
  $("#status").textContent = "";
  const tabs =
    role === "stakeholder"
      ? ["Access", "Assigned"]
      : role === "admin"
        ? ["Access"]
        : [
            "Overview",
            "Risks",
            "Controls",
            "AI agents",
            "Financial services",
            "Impact",
            "Report",
            ...(Object.keys(session.tenants).length > 1 ? ["Portfolio"] : []),
            ...(role === "owner" ? ["Scope", "Access"] : []),
          ];
  nav.innerHTML = tabs.map((v) => btn(v, "nav", v)).join("") + btn("Refresh", "nav", view);
  nav.querySelectorAll("button").forEach((b) => b.classList.toggle("selected", b.textContent === view));
  if (view === "Financial services") {
    finance = null;
    const result = await call("fs-status");
    if (id !== seq) return;
    finance = result;
    page.innerHTML = financialView(result);
  } else if (view === "AI agents") {
    const results = await call("agent-status");
    if (id !== seq) return;
    agentRows = results;
    page.innerHTML = agentView();
  } else if (view === "Portfolio") {
    const orgs = Object.keys(session.tenants);
    const results = await Promise.all(orgs.map((t) => call("portfolio", {}, t)));
    if (id !== seq) return;
    page.innerHTML =
      heading(
        "Organization portfolio",
        "Each organization is evaluated separately. Compare only equivalent assessment scopes.",
      ) +
      "<section>" +
      table(
        ["Organization", "Status", "Score", "Coverage", "Failed", "Unknown", "Overdue"],
        results.map((r) => [
          btn(r.tenant, "switch", r.tenant),
          esc(r.state),
          esc(r.summary.score),
          r.summary.coverage == null ? "—" : r.summary.coverage + "%",
          ...["fail", "unknown"].map((k) => (r.state === "active" ? r.counts[k] : "—")),
          r.state === "active" ? r.overdue : "—",
        ]),
      ) +
      "</section>";
  } else if (view === "Access") {
    const m = await call("stakeholder-status");
    if (id !== seq) return;
    members = m;
    const c = await call("names");
    if (id !== seq) return;
    capNames = c;
    page.innerHTML = access();
  } else if (view === "Assigned") {
    const b = await call("capability-board");
    if (id !== seq) return;
    page.innerHTML =
      heading("Assigned capabilities", "Local software evidence only") +
      b.capabilities
        .map(
          (x) =>
            "<section><h2>" +
            esc(x.name) +
            "</h2><p>" +
            esc(x.demonstrated) +
            "</p><small>Pending · " +
            esc(x.remaining) +
            "</small></section>",
        )
        .join("");
  } else {
    const r = await call("overview");
    if (id !== seq) return;
    doc = r;
    page.innerHTML = {
      Overview: overview,
      Risks: risks,
      Controls: controls,
      Scope: plan,
      Impact: impact,
      Report: report,
    }[view]();
  }
}
function select(t) {
  tenant = t;
  role = session.tenants[t];
  doc = members = finance = null;
  $("#role").textContent = role;
  return load(["admin", "stakeholder"].includes(role) ? "Access" : "Overview");
}
async function boot() {
  session = await (await fetch("/session")).json();
  if (session.stage === "signed-out") {
    page.innerHTML =
      '<section class="login"><div class="kicker">Cyber Engine</div><h1>Continuous cybersecurity risk and assurance</h1><p>See which controls have evidence, prioritize unresolved risks and verify corrective action.</p><a class="button" href="/login">Sign in with Keycloak</a></section>';
    return;
  }
  if (session.stage === "factor") {
    page.innerHTML =
      '<form class="login" id="factor"><h1>Verify your identity</h1><label>Authenticator code<input name="code" required autocomplete="one-time-code" pattern="[0-9]{6}" inputmode="numeric"></label><button class="primary">Verify</button></form>';
    return;
  }
  const orgs = Object.keys(session.tenants);
  user.innerHTML =
    '<span id="role"></span><select aria-label="Organization" id="org">' +
    orgs.map((t) => "<option>" + esc(t) + "</option>").join("") +
    "</select>" +
    btn("Sign out", "logout");
  $("#org").onchange = (e) => select(e.target.value).catch(error);
  setTimeout(() => location.replace("/"), Math.max(0, session.exp * 1000 - Date.now() + 500));
  await select(orgs[0]);
}
document.addEventListener("change", (e) => {
  if (e.target.id === "filter")
    document
      .querySelectorAll("[data-result]")
      .forEach((d) => (d.hidden = !!e.target.value && e.target.value !== d.dataset.result));
});
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-op]");
  if (!b) return;
  const { op, id } = b.dataset;
  b.disabled = true;
  try {
    if (op === "switch") {
      $("#org").value = id;
      return await select(id);
    }
    if (op === "nav") return await load(id);
    if (op === "fs-lang") {
      language = id;
      return await load("Financial services");
    }
    if (["fs-revoke","fs-verify","fs-close"].includes(op)) {
      if (!confirm(b.textContent+" · "+tenant+"?")) return;
      const action = {enrollment: finance.enrollment};
      if (op !== "fs-revoke") Object.assign(action,{finding: finance.oldest.finding, receipt: finance.oldest.receipt});
      const current = seq;
      await call(op, action);
      if (seq===current) await load("Financial services");
      return;
    }
    if (op === "logout") {
      await call(op);
      location.replace("/");
      return;
    }
    if (["agent-ack", "agent-approve", "agent-reject", "agent-revoke"].includes(op)) {
      const row = agentRows[id];
      if (!confirm(b.textContent + " for " + tenant + " / " + row.asset + "?")) return;
      const target = { asset: row.asset, enrollment: row.enrollment };
      if (op === "agent-revoke") await call(op, target);
      else if (op === "agent-ack") await call(op, { ...target, observation: row.queue.oldest.observation });
      else await call("agent-review", { ...target, observation: row.observation,
        decision: op === "agent-approve" ? "approve" : "reject" });
      return await load("AI agents");
    }
    if (op === "print") {
      window.print();
      return;
    }
    if (["withdraw", "close", "revoke"].includes(op) && !confirm("Confirm " + op + " for " + tenant + "?"))
      return;
    if (["run", "pause", "resume", "revoke"].includes(op))
      await call("assessment-command", { enrollment: doc.enrollment, command: op });
    else if (["ack", "verify", "close"].includes(op)) {
      const i = doc.controls[id];
      await call("work", { case: i.case, evidence: i.evidence, enrollment: doc.enrollment, action: op });
    } else {
      const m = members[id];
      await call("stakeholder-decision", {
        subject: m.subject,
        previous: m.tag,
        action: op === "withdraw" ? "revoke" : op,
      });
    }
    await load(view);
  } catch (e) {
    error(e);
  } finally {
    b.disabled = false;
  }
});
document.addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.target,
    d = new FormData(form),
    n = Math.floor(Date.now() / 1000);
  const b = form.querySelector("button");
  b.disabled = true;
  try {
    if (form.id === "factor") {
      await call("factor", { code: d.get("code") });
      location.replace("/");
      return;
    }
    if (form.id === "plan")
      await call("assessment-plan", {
        interval_seconds: +d.get("minutes") * 60,
        expires: n + +d.get("hours") * 3600,
        bindings: d.getAll("pair").map((v) => {
          const [control, asset] = v.split("|");
          return { control, asset };
        }),
      });
    if (form.id === "loss")
      await call("scenario", {
        enrollment: doc.enrollment,
        previous: doc.scenario?.tag || null,
        ...Object.fromEntries([...d].map(([k, v]) => [k, +v])),
      });
    if (form.id.startsWith("invite-")) {
      const m = members[form.id.split("-")[1]];
      await call("stakeholder-invite", {
        subject: m.subject,
        previous: m.tag,
        expires: n + +d.get("minutes") * 60,
        capabilities: d.getAll("cap").map(Number),
      });
    }
    await load(view);
  } catch (e) {
    error(e);
  } finally {
    b.disabled = false;
  }
});
window.addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});
boot().catch(error);
