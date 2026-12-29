// The voting page. It shows the paper card beside the phone, since nobody gets
// a letter in a demo.
import { code, draw, onRecord, readRules, vote, type Net, type Token } from "./phone";

const net: Net = { auditors: [1, 2, 3, 4, 5].map((i) => `/auditor/${i}`), board: "/board", log: "/log" };
const $ = (id: string) => document.getElementById(id)!;
const el = (tag: string, text = "", more: Record<string, string> = {}) => {
  const e = document.createElement(tag);
  e.textContent = text;
  for (const [k, v] of Object.entries(more)) e.setAttribute(k, v);
  return e;
};
const paint = () => new Promise((r) => setTimeout(r, 30));

async function start() {
  const res = await fetch("/envelope");
  if (!res.ok) throw new Error("There is no election yet. Run the setup first.");
  const me = await res.json(), rules = await readRules(net), { config } = rules;
  const key = `vote ${config.election}`;
  const mine: { tokens: Record<string, Token>; used: Record<string, number> } = JSON.parse(localStorage.getItem(key) ?? '{"tokens":{},"used":{}}');
  const keep = () => localStorage.setItem(key, JSON.stringify(mine));

  const showCard = () => {
    const c = $("card");
    c.replaceChildren(el("h1", `Paper card ${me.card.card}`), el("p", "This comes by mail. Use one line for each vote, from the top."));
    for (const q of config.questions) {
      const t = el("table"), head = el("tr");
      head.append(...["Line", "Cast key", ...q.options].map((x) => el("th", x)));
      t.append(head);
      for (const l of me.card.questions[q.id]) {
        const row = el("tr", "", l.line <= (mine.used[q.id] ?? 0) ? { class: "used" } : {});
        row.append(...[`${l.line}`, l.key, ...l.codes].map((x) => el("td", x)));
        t.append(row);
      }
      c.append(el("h2", q.text), t);
    }
  };

  const showForm = () => {
    const form = $("form") as HTMLFormElement;
    form.hidden = false;
    form.replaceChildren();
    for (const q of config.questions) {
      const box = el("fieldset");
      box.append(el("legend", q.text));
      q.options.forEach((o, i) => {
        const l = el("label"), r = el("input", "", { type: "radio", name: "choice", value: `${q.id} ${i}`, required: "" });
        l.append(r, ` ${o}`);
        box.append(l);
      });
      form.append(box);
    }
    const l = el("label", "Cast key from the next unused line of that question");
    l.append(el("input", "", { name: "key", required: "", autocomplete: "off", autocapitalize: "characters" }));
    form.append(l, el("button", "Vote"));
  };

  $("who").textContent = `The record is co-signed by at least three auditors. You are ${me.name}.`;
  showCard();
  showForm();
  $("form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const form = ev.target as HTMLFormElement, data = new FormData(form), out = $("out"), button = form.querySelector("button")!;
    const [q, c] = (data.get("choice") as string).split(" ");
    const say = async (s: string) => { out.textContent = s; await paint(); };
    button.disabled = true;
    try {
      if (!mine.tokens[q]) {
        await say("Asking the auditors for your one token. They sign it without seeing it…");
        mine.tokens[q] = await draw(net, rules, me, q);
        keep();
      }
      await say("Sealing your vote and showing the auditors it is valid…");
      const line = (mine.used[q] ?? 0) + 1;
      const v = await vote(net, rules, mine.tokens[q], me.card.card, line, data.get("key") as string, Number(c));
      mine.used[q] = line;
      keep();
      showCard();
      await say("Recorded. Asking three auditors for your code…");
      const digits = await code(net, rules, v), there = await onRecord(net, rules, v);
      out.replaceChildren(
        el("div", `Line ${line} of your card, under "${config.questions.find((x) => x.id === q)!.options[Number(c)]}", must say`), el("div", digits, { class: "code" }),
        el("div", `If it says something else, vote again on another phone with the next line.\n${there ? `Your sealed ballot is entry ${v.index} on the public record.` : "Your ballot is NOT on the public record. Call the union office."}`),
      );
      form.reset();
    } catch (e) {
      out.textContent = `Not recorded: ${(e as Error).message}`;
    }
    button.disabled = false;
  });
}
start().catch((e) => ($("who").textContent = e.message));
