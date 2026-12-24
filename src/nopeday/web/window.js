// The page only draws what `window.py` says, and tells it what was pressed. Names of programs come from outside, so everything is set
// as text and never as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const SIGNS = {
  todo: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4", hand: "M12 4a4 4 0 100 8 4 4 0 000-8zM4 21c1-5 4-7 8-7s7 2 8 7", know: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 11v5M12 8h.01",
  servers: "M5 4h14a2 2 0 012 2v3a2 2 0 01-2 2H5a2 2 0 01-2-2V6a2 2 0 012-2zM5 13h14a2 2 0 012 2v3a2 2 0 01-2 2H5a2 2 0 01-2-2v-3a2 2 0 012-2zM7 7.500h.01M7 16.500h.01",
  history: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 7v5l3 2", settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.500a2.500 2.500 0 100 5 2.500 2.500 0 000-5zM9 14.500a2.500 2.500 0 100 5 2.500 2.500 0 000-5z",
  computer: "M4 4h16a1 1 0 011 1v10a1 1 0 01-1 1H4a1 1 0 01-1-1V5a1 1 0 011-1zM9 20h6M12 16v4", blocks: "M12 3l8 4.500v9L12 21l-8-4.500v-9zM4 7.500l8 4.500 8-4.500M12 12v9", runtime: "M8 6l-6 6 6 6M16 6l6 6-6 6",
  image: "M3 7h18v12H3zM3 11h18M8 7V4h8v3", wordpress: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  find: "M11 4a7 7 0 100 14 7 7 0 000-14zM16 16l5 5", again: "M20 11a8 8 0 10-2 6M20 5v6h-6", check: "M5 12.500l4.500 4.500L19 7.500", help: "M12 3a9 9 0 100 18 9 9 0 000-18zM9.500 9.500a2.500 2.500 0 113.500 2.300c-.7.3-1 .8-1 1.700M12 16.500h.01",
  light: "M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.500 1.500M17.500 17.500L19 19M5 19l1.500-1.500M17.500 6.500L19 5", dark: "M20 14a8 8 0 01-10-10 8 8 0 1010 10z",
};
let key = "", texts = {}, view = null, version = -1, place = "todo", chosen = "", card = null, extra = {}, showLog = false, told = 0, drawn = {}, sheet = "", over = false, finding = 0;

function make(tag, name = "", ...inside) {
  const made = document.createElement(tag);
  if (name) made.className = name;
  made.append(...inside.filter((x) => x !== null && x !== undefined && x !== ""));
  return made;
}
function press(name, does, ...inside) {
  const made = make("button", name, ...inside);
  made.type = "button";
  made.addEventListener("click", does);
  return made;
}
function sign(name) {
  const made = document.createElementNS("http://www.w3.org/2000/svg", "svg"), path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  made.setAttribute("class", "i"); made.setAttribute("viewBox", "0 0 24 24"); made.setAttribute("aria-hidden", "true");
  path.setAttribute("d", SIGNS[name] || SIGNS.blocks);
  made.append(path);
  return made;
}
function toggle(on, label, does) {
  const made = press("switch", () => { made.setAttribute("aria-checked", String(!on)); does(!on); });
  made.setAttribute("role", "switch"); made.setAttribute("aria-checked", String(on)); made.setAttribute("aria-label", label);
  return made;
}

// --- to and from the program

async function send(what, more = {}, secret = key) {
  const answer = await fetch("/", { method: "POST", headers: { "Content-Type": "application/json", "X-Nopeday": secret }, body: JSON.stringify({ what, ...more }) });
  if (!answer.ok) throw new Error(String(answer.status));
  return answer.json();
}
const act = (what, more) => send(what, more).catch(() => ({}));

async function begin() {
  const ticket = location.hash.slice(1);
  history.replaceState(null, "", "/");
  try {
    key = ticket ? (await send("enter", {}, ticket)).key : sessionStorage.getItem("key") || "";
    if (!key) throw new Error("no key");
    sessionStorage.setItem("key", key);
  } catch { $("alone").hidden = false; return; }
  let failed = 0;
  while (!over) {
    try {
      const news = await send("news", { version, language: texts.language_code || "", log: showLog });
      failed = 0; version = news.version;
      if (news.texts) { texts = { ...news.texts, language_code: news.view.language }; drawn = {}; }
      view = news.view;
      if (view.over) { end(); break; }
      draw();
    } catch (error) {
      if (error.message === "403" || ++failed > 3) { end(); break; }
      await new Promise((go) => setTimeout(go, 400));
    }
  }
}
function end() {
  over = true;
  if ($("sheet").open) $("sheet").close();
  $("nav").hidden = $("main").hidden = true;
  $("alone").replaceChildren(make("h1", "", texts.ended || "nopeday"), make("p", "soft", texts.endednote || ""), make("p", "command", "nopeday"));
  $("alone").hidden = false;
  window.close();
}
window.addEventListener("pagehide", () => { if (key && !over) fetch("/", { method: "POST", keepalive: true, headers: { "Content-Type": "application/json", "X-Nopeday": key }, body: '{"what":"bye"}' }).catch(() => {}); });
window.addEventListener("beforeunload", (event) => { if (view && view.task && !view.task.over && !over) event.preventDefault(); });

// --- the page

function changed(name, ...what) {  // draws a part again only if something in it is new, so that nothing jumps
  const now = JSON.stringify(what);
  if (drawn[name] === now) return false;
  drawn[name] = now;
  return true;
}
function go(where) {
  place = where; chosen = ""; card = null; extra = {};
  if (["servers", "history"].includes(where)) act(where).then((got) => { extra = got; draw(); });
  draw(); $("main").scrollTop = 0;
}
function draw() {
  document.documentElement.lang = view.language;
  document.documentElement.dataset.colours = view.colours;
  $("nav").hidden = $("main").hidden = false;
  if (changed("nav", place, view.counts, view.latest, view.colours, view.ready.some((x) => x.colour === "red"), view.hand.some((x) => x.colour === "red"), view.server)) drawNav();
  const list = place === "todo" ? view.ready : place === "hand" ? view.hand : null;
  if (list && !view.looking && !list.some((x) => x.id === chosen)) { chosen = list.length && !narrow() ? list[0].id : ""; card = null; }
  if (changed("main", place, view.looking, view.head, view.main, view.ready, view.hand, view.know, view.compared, view.old, view.detailed, view.daily, view.latest, view.computer, view.colours, extra, chosen)) {
    if (chosen && !view.looking) act("card", { id: chosen }).then((got) => { card = got.card || null; drawCard(); });
    drawMain();
  }
  drawSheet();
  if (view.notice[1] > told) { told = view.notice[1]; toast(view.notice[0]); }
}
const narrow = () => matchMedia("(max-width: 1020px)").matches;

function drawNav() {
  const item = (name) => {
    const made = press(place === name ? "on" : "", () => go(name), sign(name), make("span", "text", texts[name]));
    made.title = texts[name];
    if (place === name) made.setAttribute("aria-current", "page");
    const count = { todo: view.counts.ready, hand: view.counts.hand }[name], urgent = (name === "todo" ? view.ready : view.hand).some((x) => x.colour === "red" && !x.state);
    if (count) made.append(make("span", "count" + (urgent ? " red" : ""), String(count)));
    if (name === "settings" && view.latest) made.append(make("span", "dot"));
    return made;
  };
  const icon = make("img"); icon.src = "/icon.svg"; icon.alt = "";
  const modes = make("div", "modes", ...["light", "dark"].map((name) => { const made = press(view.colours === name ? "on" : "", () => act("colours", { name }), sign(name)); made.title = texts[name]; made.setAttribute("aria-label", texts[name]); return made; }));
  $("nav").replaceChildren(make("div", "logo", icon, make("b", "", "nopeday")), ...(view.server ? [] : [item("todo")]), item("hand"), item("know"), make("div", "gap"), item("servers"), item("history"), item("settings"), modes);
}

function drawMain() {
  const typed = document.activeElement && document.activeElement.id === "find" ? [$("find").selectionStart, $("find").value] : null;
  if (view.server && place === "todo") { place = "hand"; drawNav(); }
  const rowsAt = document.querySelector(".list") ? document.querySelector(".list").scrollTop : 0;
  const page = make("div", "wide" + ((place === "todo" || place === "hand") && !view.looking ? " split" : ""));
  if (view.looking && !["settings", "history", "servers"].includes(place)) page.append(waiting());
  else if (place === "settings") page.append(make("h1", "", texts.settings), ...settings());
  else if (place === "servers") page.append(make("h1", "", texts.servers), ...servers());
  else if (place === "history") page.append(make("h1", "", texts.history), past());
  else page.append(heading(), ...(place === "know" ? knowledge() : [tools(), rows(place === "todo" ? view.ready : view.hand)]));
  const at = $("main").scrollTop;
  $("main").replaceChildren(page);
  $("main").scrollTop = at;
  if (document.querySelector(".list")) document.querySelector(".list").scrollTop = rowsAt;
  if (typed && $("find")) { $("find").value = typed[1]; $("find").focus(); $("find").setSelectionRange(typed[0], typed[0]); }
  drawCard();
}
function waiting() {
  const stages = view.looking.stages, last = stages.length - 1;
  return make("div", "wait", make("div", "ring"), make("h1", "", view.looking.title), make("div", "stages", ...stages.map((x, n) => make("div", "stage", n < last ? sign("check") : make("i"), x))), make("p", "soft", view.looking.note));
}
function heading() {
  if (place === "know" || place === "hand" && !view.server) return make("div", "heading", make("h1", "", texts[place]), make("p", "soft", texts[place + "note"]));
  const head = view.head, under = make("div", "under", ...head.more.map((x) => make("span", "", x)), view.compared ? make("span", view.old ? "old" : "", view.compared) : null);
  const words = make("div", "", head.title ? make("h1", "", (view.server ? view.computer + ": " : "") + head.title, head.urgent ? make("em", "", head.urgent) : null) : null, under);
  const { text, what } = view.main;
  const call = press("call", () => (what === "start" ? act("update") : what === "hand" ? go("hand") : act("again")), text);
  call.disabled = !what;
  return make("div", "heading", head.problem ? make("div", "problem", head.problem) : null, make("div", "top", words, call));
}
function tools() {
  const find = make("input"), look = press("button", () => act("again"), sign("again"), texts.again);
  find.id = "find"; find.placeholder = texts.find; find.setAttribute("aria-label", texts.find); find.value = view.sought; find.autocomplete = "off"; find.spellcheck = false;
  find.addEventListener("input", () => { clearTimeout(finding); finding = setTimeout(() => act("find", { text: find.value }), 160); });
  return make("div", "tools", make("label", "field", sign("find"), find), look);
}
function rows(list) {
  const side = make("aside", "card side" + (chosen ? " up" : "")); side.id = "side"; side.hidden = !list.length;
  const made = list.map((x) => {
    const open = press("open", () => { chosen = x.id; card = null; draw(); }, make("span", "sign " + (x.state === "done" ? "green" : x.colour), sign(x.state === "done" ? "check" : x.kind)),
      make("span", "words", make("span", "name", x.name, x.new ? make("span", "fresh", x.new) : null), make("span", "short", x.short)), make("span", "pill " + (x.state === "done" ? "green" : x.state ? "amber" : x.colour), x.level));
    const row = make("div", "row" + (x.id === chosen ? " on" : "") + (place === "todo" && !x.chosen && !x.state ? " out" : ""), open);
    if (place === "todo" && !x.state) row.append(toggle(x.chosen, `${texts.toggle}: ${x.name}`, (on) => act("choose", { id: x.id, on })));
    return row;
  });
  return make("div", "columns", made.length ? make("div", "list", ...made) : make("div", "card none", texts.empty), side);
}
function drawCard() {
  const side = $("side");
  if (!side) return;
  if (!card || card.id !== chosen) { side.replaceChildren(); return; }
  const c = card, total = c.holes.reduce((a, x) => a + x.count, 0), parts = [press("button shut", () => { chosen = ""; draw(); }, texts.close), make("span", "pill " + (c.state === "done" ? "green" : c.colour), c.level), make("h2", "", c.name)];
  parts.push(...(c.facts.length ? c.facts.map((x) => make("p", "soft", x)) : [make("p", "soft", c.about)]));
  if (c.reasons.length) parts.push(make("h3", "", texts.why), ...c.reasons.map((x) => make("div", "reason", make("span", "sign " + c.colour, "!"), x)));
  parts.push(make("h3", "", c.number));
  if (total) {
    parts.push(make("div", "bar", ...c.holes.map((x) => { const made = make("i", x.colour); made.style.flexGrow = x.count; return made; })));
    parts.push(make("div", "legend", ...c.holes.map((x) => make("span", "", make("i", x.colour), `${x.text} ${x.count}`))));
  }
  parts.push(make("h3", "", c.here ? texts.happens : texts.what), make("p", "soft", c.effect));
  if (c.lines.length) parts.push(make("h3", "", c.command ? texts.command : texts.advice), ...[c.login, ...c.lines].filter(Boolean).map((x, n) => (c.command && n < (c.login ? 2 : 1) ? make("span", "command", x) : make("p", "soft", x))));
  if (c.where) parts.push(make("h3", "", texts.where), make("p", "soft", c.where));
  if (c.problem) parts.push(make("p", "note", c.problem));
  if (c.packages.length) parts.push(make("h3", "", texts.packages), ...c.packages.map((x) => make("div", "part", make("b", "", x.name), x.exploited ? make("span", "bad", x.exploited) : null, make("div", "soft", x.ids), make("div", "soft", x.where))));
  if (c.able || c.command) parts.push(make("div", "buttons", c.able ? press("button", () => act("update", { id: c.id }), texts.one) : null, c.command ? press("button", () => copy(c.command), texts.copy) : null));
  side.replaceChildren(...parts);
}
function knowledge() {
  return view.know.length ? view.know.map((x) => make("section", "card know", make("h2", "", x.title), make("ul", "", ...x.lines.map((y) => make("li", "", y))))) : [make("div", "card none", texts.empty)];
}
function servers() {
  const field = make("input"), wrong = make("p", "said warn"), known = extra.servers || [];
  field.placeholder = "root@203.0.113.7"; field.setAttribute("aria-label", texts.add); field.autocomplete = "off"; field.spellcheck = false;
  const add = () => { if (field.value.trim()) act("server", { name: field.value, new: true }).then((got) => { if (got.error) wrong.textContent = got.error; else go("hand"); }); };
  field.addEventListener("keydown", (event) => { if (event.key === "Enter" && !event.isComposing) add(); });
  const row = (name, present, more, ...buttons) => make("div", "setting", make("div", "", make("b", "", name), more ? make("span", "soft", more) : null), make("div", "tongues", ...buttons, present ? sign("check") : null));
  return [make("section", "card", row(texts.here, !view.server, "", view.server ? press("button", () => act("server", { here: true }).then(() => go("todo")), texts.look) : null),
    ...known.map((x) => row(x.name, x.present, x.kept ? "" : texts.ssh, x.kept && !x.present ? press("button", () => act("remove", { name: x.name }).then((got) => { extra = got; draw(); }), texts.remove) : null,
      x.present ? null : press("button", () => act("server", { name: x.name }).then(() => go("hand")), texts.look)))),
  make("section", "card", make("b", "", texts.add), make("div", "tools asks-server", make("label", "field", sign("servers"), field), press("button main", add, texts.look)), wrong, make("p", "soft", texts.serversnote))];
}
function past() {
  const list = extra.history;
  if (!list) return "";
  if (!list.length) return make("div", "card none", texts.none);
  return make("section", "card", ...list.map((x) => make("div", "setting", make("div", "", make("b", "", x.what), make("span", "soft", x.when), ...(view.detailed ? x.commands.map((y) => make("span", "command", y)) : [])), make("span", "pill " + (x.good ? "green" : "amber"), x.text))));
}
function settings() {
  const pick = (name, on, does, ...inside) => { const made = press(name, does, ...inside); made.setAttribute("role", "radio"); made.setAttribute("aria-checked", String(on)); return made; };
  const row = (title, note, control) => make("div", "setting", make("div", "", make("b", "", title), note ? make("span", "soft", note) : null), control);
  return [
    make("section", "card", make("b", "", texts.colours), make("div", "looks", ...["light", "dark", "auto"].map((name) => pick("look " + name, view.colours === name, () => act("colours", { name }), make("span"), texts[name])))),
    make("section", "card", make("b", "", texts.language), make("div", "tongues", ...Object.entries(view.languages).map(([code, name]) => pick("button", view.language === code, () => act("language", { code }).then(() => { if (view.language !== code) go("todo"); }), name)))),
    make("section", "card", row(texts.view, texts.viewnote, toggle(view.detailed, texts.view, (on) => act("view", { on }))),
      row(texts.daily, "", press("button", () => act("daily"), view.daily ? texts.on : texts.off)),
      row(texts.report, texts.reportnote, press("button", report, texts.save)),
      row(texts.upgrade, view.versiontext, view.upgradable ? press("button main", () => act("upgrade"), texts.upgrade) : null)),
    make("section", "card know", make("h2", "", texts.help), ...texts.helptext.split("\n").map((x) => make("p", "plain", x))),
  ];
}
async function report() {
  const got = await act("report");
  if (!got.html) return;
  const link = make("a"); link.href = URL.createObjectURL(new Blob([got.html], { type: "text/html" })); link.download = got.name;
  link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}
function copy(text) { navigator.clipboard.writeText(text).then(() => toast(texts.copied), () => {}); }
let toasting = 0;
function toast(text) { $("toast").textContent = text; $("toast").classList.add("on"); clearTimeout(toasting); toasting = setTimeout(() => $("toast").classList.remove("on"), 4500); }

// --- what lies over the page: a question, or an update that runs

function drawSheet() {
  const now = view.task ? "task" + view.task.number : view.login ? "login" : view.question ? "question" + view.question.number : "";
  if (now !== sheet) {
    sheet = now; drawn.sheet = drawn.asks = "";
    if (!now) { if ($("sheet").open) $("sheet").close(); return; }
    $("sheet").replaceChildren(...(view.task || view.login ? [make("h2"), make("div", "inside"), make("div", "buttons")] : question(view.question)));
    if (!$("sheet").open) $("sheet").showModal();
    const calm = $("sheet").querySelector("[data-calm]"); if (calm) calm.focus();
  }
  if (view.task) drawTask(view.task);
  else if (view.login && changed("asks", view.login.number)) fill("nopeday", [asks(view.login)], []);
}
$("sheet").addEventListener("cancel", (event) => { event.preventDefault(); if (view && view.question && !view.task) act("no"); });
function fill(title, inside, buttons) {
  const [head, middle, below] = $("sheet").children;
  head.textContent = title; middle.replaceChildren(...inside); below.replaceChildren(...buttons); below.hidden = !buttons.length;
}
function late(button) { button.disabled = true; setTimeout(() => { button.disabled = false; }, 700); return button; }  // `window.py` takes no yes before that either
function question(q) {
  const no = press("button", () => act("no"), q.no); no.dataset.calm = "1";
  return [make("h2", "", q.title), make("div", "inside", q.lead ? make("p", "soft", q.lead) : null, ...q.parts.flatMap((x) => [x.name ? make("h3", "", x.name) : null, x.effect ? make("p", "soft", x.effect) : null, ...x.commands.map((y) => make("span", "command", y)), ...x.notes.map((y) => make("p", "soft", y))].filter(Boolean)), q.note ? make("p", "note", q.note) : null),
    make("div", "buttons", no, late(press("button main", () => act("yes", { number: q.number }), q.yes)))];
}
const saying = (lines) => lines.map(([style, text]) => (style === "command" ? make("span", "command", text) : make("p", "said " + style, text)));
function asks(q) {
  const box = make("div", "asks", make("b", "", q.title), ...saying(q.lines)), answer = (yes) => act("answer", { number: q.number, yes });
  const no = q.no ? press("button", () => answer(false), q.no) : null, buttons = make("div", "buttons", no);
  if (q.yes) {
    const yes = late(press("button main", () => answer(true), q.yes)); late(no);
    buttons.append(yes);
    setTimeout(() => (q.calm === "yes" ? yes : no).focus(), 720);
  } else {
    const field = make("input"), go = () => { if (field.value || q.kind === "text") { act("answer", { number: q.number, text: field.value }); field.value = ""; } };
    field.autocomplete = "off"; field.spellcheck = false; field.setAttribute("aria-label", q.title);
    if (q.kind === "secret") { if (CSS.supports("-webkit-text-security", "disc")) field.className = "hidden"; else field.type = "password"; }  // the browser does not offer to keep it
    field.addEventListener("keydown", (event) => { if (event.key === "Enter" && !event.isComposing) go(); });
    box.append(make("label", "field", field)); buttons.append(press("button main", go, texts.send));
    setTimeout(() => field.focus(), 30);
  }
  box.append(buttons);
  return box;
}
function drawTask(task) {
  if (changed("sheet", task.items, task.stuck && task.rest, task.over, Boolean(task.asked), task.asked && task.asked.number, showLog)) {
    const item = (x) => make("div", "item " + (x.state === "now" ? "now" : x.state ? "" : "later"),
      x.state === "now" ? make("span", "ring") : make("span", "sign " + ({ good: "green", bad: "amber", nothing: "amber" }[x.state] || "none"), x.state === "good" ? sign("check") : x.state === "bad" || x.state === "nothing" ? "!" : ""),
      make("div", "words", make("b", "", x.name), ...(x.state === "now" ? [progress()] : saying(x.outcome))));
    const log = make("pre", "log"), inside = [...task.items.map(item), task.after.length ? make("div", "note", ...task.after.map((x) => make("p", "", x))) : null].filter(Boolean);
    if (task.asked) inside.splice(task.items.findIndex((x) => x.state === "now") + 1, 0, asks(task.asked));
    if (showLog && !task.over) inside.push(log);
    const buttons = [];
    if (!task.over && !task.stuck) buttons.push(press("button", () => { showLog = !showLog; drawTask(task); }, showLog ? texts.nolog : texts.log), press("button", () => stop(task), texts.stop));
    if (task.stuck) buttons.push(press("button", () => act("rest", { number: task.rest, yes: false }), task.no), late(press("button main", () => act("rest", { number: task.rest, yes: true }), task.yes)));
    if (task.over) buttons.push(press("button main", () => { showLog = false; act("finish"); }, task.button));
    fill(task.title, inside, buttons); drawn.log = "";
    if (task.over || task.stuck) $("sheet").querySelector(".buttons .button").focus();
  }
  const bar = $("sheet").querySelector(".line"), log = $("sheet").querySelector(".log");
  if (bar) {
    const waits = Boolean(task.asked) && task.asked.kind !== "quiet";  // a quiet one may be at work
    bar.classList.toggle("open", task.share === null && !waits); bar.classList.toggle("off", waits); bar.firstChild.style.width = task.share === null ? "" : `${Math.round(100 * task.share)}%`;
    bar.previousSibling.textContent = task.doing; bar.nextSibling.textContent = task.now;
  }
  if (log && changed("log", task.log)) { const below = log.scrollHeight - log.scrollTop - log.clientHeight < 40; log.textContent = task.log.join("\n"); if (below) log.scrollTop = log.scrollHeight; }
}
function progress() { return make("div", "", make("div", "said"), make("div", "line", make("i")), make("div", "said")); }
let stopping = 0;
function stop(task) {  // the first press says what it can do, the second one does it
  if (Date.now() - stopping < 8000) { stopping = 0; act("stop", { number: task.number }); return; }
  stopping = Date.now(); toast(texts.stopnote + " " + texts.twice);
}

document.addEventListener("keydown", (event) => {
  if (event.key === "/" && $("find") && !$("sheet").open && document.activeElement !== $("find")) { event.preventDefault(); $("find").focus(); }
  if (event.key === "Escape" && document.activeElement === $("find") && $("find").value) { $("find").value = ""; act("find", { text: "" }); }
});
begin();
