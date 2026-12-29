{
const $ = s => document.querySelector(s), main = $('#main');
const esc = s => String(s).replace(/'/g, '’').replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
const wait = ms => new Promise(r => setTimeout(r, ms));
const url = f => new URL(f, document.baseURI).href;

// ---- talking to the election -------------------------------------------
let call;
async function connect() {
  const viaWorker = () => new Promise((ok, no) => {
    const w = new Worker(url('engine.js')), open = new Map();
    let n = 0;
    w.onmessage = ({ data: { id, out, err } }) => {
      const p = open.get(id); open.delete(id);
      err === undefined ? p.ok(out) : p.no(new Error(err));
    };
    w.onerror = e => { e.preventDefault(); no(new Error('worker')); };
    const ask = (cmd, ...args) => new Promise((ok, no) => { open.set(++n, { ok, no }); w.postMessage({ id: n, cmd, args }); });
    ask('boot', url('ddcore_bg.wasm')).then(() => ok(ask), no);
  });
  const here = async () => {
    for (const f of ['ddcore.js', 'engine.js']) await new Promise((ok, no) => {
      const s = document.createElement('script');
      s.src = url(f); s.onload = ok; s.onerror = () => no(new Error('the voting code did not load')); document.head.append(s);
    });
    await engineHere('boot', [url('ddcore_bg.wasm')]);
    return async (cmd, ...args) => { await wait(20); return engineHere(cmd, args); };
  };
  try { call = await viaWorker(); } catch { call = await here(); }
}

// ---- state ---------------------------------------------------------------
let S, busy = false;
const U = {};
const fresh = () => Object.assign(U, { stage: 'pick', pick: null, bug: false, alert: false, lines: [], filter: 'all', sel: null, raw: '', err: '', out: {}, checks: null, go: null, goMsg: '', running: false });
fresh();
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const nth = n => ['1st', '2nd', '3rd'][n] || n + 1 + 'th';
const tab = () => ['vote', 'record', 'count', 'attacks', 'limits'].find(t => location.hash === '#' + t) || 'vote';

async function act(cmd, ...args) {
  S = await call(cmd, ...args);
  U.lines.push(...await call('lines', U.lines.length));
}
async function boot() {
  const step = (n, t) => { $('#prog').value = n; $('#stage').textContent = t; };
  await connect();
  step(1, 'Making the auditors’ signing key and splitting it five ways.');
  await call('make_keys');
  step(2, 'Twelve key-holders make the vote key. The print office prints 54 cards.');
  await act('start', Date.now() / 1000);
  step(3, 'Day 1. Members start voting.');
  await act('next_day');
  step(4, 'Day 2.');
  await act('next_day');
  step(5, 'Ready.');
  draw();
}

// ---- views ---------------------------------------------------------------
const views = {
  vote() {
    const { me } = S, last = me.votes.at(-1), open = S.phase === 'voting';
    const answered = U.stage === 'stored' || U.stage === 'wrong';
    const live = U.stage === 'pick' ? me.line : last?.line;
    const card = `<div class="card"><h2>Your code card <span>${esc(me.card.id)}</span></h2>
      <p>Mailed to you on paper. Each line is good for one vote.</p>
      <table><thead><tr><th>Cast key</th>${S.choices.map(c => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>
      ${me.card.lines.map((l, i) => `<tr class="${i === live && open ? 'live' : i < me.line ? 'used' : ''}"><th>${nth(i)} vote<small>${esc(l.key)}</small></th>${l.codes.map((c, m) =>
        `<td>${answered && i === last?.line && m === last.pick ? `<mark>${esc(c)}</mark>` : esc(c)}</td>`).join('')}</tr>`).join('')}
      </tbody></table></div>`;
    let p;
    if (!open) p = `<h1>Voting is closed</h1><p>${me.votes.length ? 'Your last vote is in the count.' : 'You didn’t vote this time.'}</p><div class="row"><button data-a="go" data-t="count">See the count</button><button class="alt" data-a="restart">Start over</button></div>`;
    else if (S.down) p = `<h1>The service is down today</h1><p>Nobody can vote right now, and nobody loses their vote. There ${S.days - S.day === 1 ? 'is 1 day' : `are ${S.days - S.day} days`} left.</p><div><button data-a="next">Go to tomorrow</button></div>`;
    else if (!me.token) p = `<h1>${esc(S.question)}</h1><p>First, use your ID to draw one anonymous voting token. Three of five rival auditors check that you’re on the roll and sign a sealed number. They never see the token inside.</p>
      <div><button data-a="draw">Use my ID</button></div><p class="small">Sample vote. You and ${S.roll - 1} made-up members are on the roll.</p>`;
    else if (U.stage === 'code') p = `<h1>Check this code</h1><p class="big">${esc(last.shown)}</p>
      <p>Find line ${last.line + 1} on your card, under <b>${esc(S.choices[last.pick])}</b>. Is it the same code?</p>
      <div class="row"><button data-a="same">It’s the same</button><button class="alt" data-a="differs">It’s different</button></div>`;
    else if (U.stage === 'stored') p = `<h1>Stored as you cast it</h1><p>Only your paper card has that code, or three auditors working together. So your phone couldn’t have faked it. Your sealed ballot is <a href="#record">entry ${last.index}</a> on the public record.</p>
      <div class="note"><b>Someone watching you?</b><span>Vote the way they want. Then vote again alone, before day ${S.days} ends. Only your newest vote counts, and the record doesn’t show that you voted twice.</span></div>
      <div class="row">${me.line < 3 ? `<button class="alt" data-a="again">Vote again with line ${me.line + 1}</button>` : '<p class="small">You’ve used all three lines on this card.</p>'}<button data-a="next">Go to the next day</button></div>`;
    else if (U.stage === 'wrong') p = `<h1>Your phone changed your vote</h1><p>You picked ${esc(S.choices[last.pick])}. The auditors worked out code ${esc(last.shown)} from what was really sealed, and that’s the code for ${esc(S.choices[me.card.lines[last.line].codes.indexOf(last.shown)] ?? 'another choice')}.</p>
      <div class="note bad"><b>Report sent</b><span>A report alone isn’t proof, since anyone could make one up. But it makes the auditors cast more test votes, and those are proof. Reports are added up at the end of the day, so nobody can match yours to a ballot.</span></div>
      <div class="row">${me.line < 3 ? '<button data-a="clean">Vote again on a clean phone</button>' : '<p class="small">You’ve used all three lines. The union hall can give you a new card.</p>'}</div>`;
    else p = `<h1>${esc(S.question)}</h1>
      ${U.alert ? `<div class="note"><b>ID alert</b><span>Your ID drew a voting token on day ${U.alert}. If that wasn’t you, tell the auditors. You won’t get an alert when you vote again, so nobody can count your votes from your alerts.</span></div>` : ''}
      <fieldset class="opts"><legend class="small">Pick one${me.line ? `. This uses line ${me.line + 1} of your card.` : ''}</legend>${S.choices.map((c, i) => `<label><input type="radio" name="pick" id="pick${i}" value="${i}" ${U.pick === i ? 'checked' : ''}>${esc(c)}</label>`).join('')}</fieldset>
      <label class="sw"><input type="checkbox" id="bug" ${U.bug ? 'checked' : ''}><span><b>Put malware on this phone</b>It will quietly seal a different choice.</span></label>
      <div><button data-a="cast" ${U.pick === null ? 'disabled' : ''}>Seal and send</button></div>`;
    return `<div class="vote"><div class="tint">${card}</div><div class="phone">${U.err ? `<div class="note bad">${esc(U.err)}</div>` : ''}${p}</div></div>`;
  },

  record() {
    const group = k => ({ ballot: 'ballot', draw: 'draw', testdraw: 'test', testopen: 'test', report: 'report', outage: 'report' })[k] || 'other';
    const names = { all: 'All', ballot: 'Sealed ballots', draw: 'Tokens drawn', test: 'Test votes', report: 'Reports', other: 'Everything else' };
    const num = {}; for (const l of U.lines) num[group(l.kind)] = (num[group(l.kind)] || 0) + 1;
    num.all = U.lines.length;
    const mine = new Set(S.me.votes.map(v => v.index)), tests = new Set(S.tests.map(t => t.index)), days = {};
    for (const l of U.lines) (days[S.phase !== 'voting' && l.i >= U.lines.findIndex(x => x.kind === 'close') ? 'Count' : 'Day ' + l.day] ||= []).push(l);
    const l = U.lines[U.sel];
    return `<div class="wrap"><div class="stack"><h1>${plural(S.size, 'entry').replace('entrys', 'entries')}, signed by ${S.signed.length} of ${S.auditors.length} rivals</h1>
      <p>Everything that happens lands here for anyone to read. Each square is one entry. Tap one to open it.${mine.size ? ' Yours has a yellow ring, which only your phone can show.' : ''}</p></div>
      <div class="chips">${Object.keys(names).filter(k => num[k]).map(k => `<button data-a="filter" data-k="${k}" aria-pressed="${U.filter === k}">${k === 'all' ? '' : `<i class="sq k-${k}"></i>`}${names[k]} ${num[k]}</button>`).join('')}</div>
      <div class="two"><div class="tape">${Object.entries(days).map(([d, v]) => `<div><span>${d}</span><div class="cells">${v.map(l => `<button data-a="sel" data-i="${l.i}" aria-label="Entry ${l.i}: ${esc(l.note)}" aria-pressed="${U.sel === l.i}" class="k-${group(l.kind)}${U.filter !== 'all' && U.filter !== group(l.kind) ? ' dim' : ''}${mine.has(l.i) ? ' me' : ''}"></button>`).join('')}</div></div>`).join('')}</div>
      <div class="stack" id="detail">${l ? `<h2>Entry ${l.i}</h2><p>${esc(l.note)}${mine.has(l.i) ? ', yours' : ''}.${l.kind === 'ballot' ? ' Nobody can open it alone.' : ''}</p><p class="small">Day ${l.day}, ${l.bytes.toLocaleString()} bytes, hash <code>${l.hash}…</code></p><pre class="raw" tabindex="0">${esc(U.raw)}</pre>` : ''}
        <h2>Latest signature</h2><p>Each auditor signs only if every older entry is unchanged. The format is the one that Tessera, Google’s log library, uses.</p><pre tabindex="0">${esc(S.checkpoint)}</pre></div></div></div>`;
  },

  count() {
    const work = S.holders.filter(h => !h.lost).length, r = S.result;
    const groups = [['Open the test votes', 1, () => { const n = S.tests.filter(t => t.shown !== t.expect).length; return `${S.tests.length} test votes, ${n ? n + ' stored wrong' : 'all stored as cast'}.`; }, 'They leave the count here.'],
      ['Shuffle the ballots three times', 4, () => 'Accept campaign, Reject campaign and University A each reordered them and proved they changed nothing.', 'One honest shuffler is enough to hide who sent what.'],
      ['Drop older votes', 6, () => note('repeats') + '. Nobody learns whose.', 'Votes with the same hidden token are matched, and the newest stays.'],
      ['Shuffle again', 9, () => 'Done three times, with proofs.', 'So the tokens can be opened safely.'],
      ['Check every token', 10, () => note('tokens') + '. Each was signed by three auditors and used once.', 'A vote without a genuine token is thrown out.'],
      ['Shuffle the votes alone', 13, () => 'Done three times, with proofs.', 'So no vote can be tied to a token.'],
      ['Open the votes', 14, () => note('votes') + '.', 'Seven keys work together.']];
    const note = k => esc(U.lines.find(l => l.kind === k)?.note ?? '');
    const at = S.phase === 'voting' ? -1 : S.step;
    const steps = `<ol class="steps">${groups.map(([t, end, did, will], i) => { const from = i ? groups[i - 1][1] + 1 : 0, c = at > end ? 'done' : at >= from ? 'now' : ''; return `<li class="${c}"><i></i><div><b>${t}</b><small>${c === 'done' ? did() : will}</small></div></li>`; }).join('')}</ol>`;
    const key = '<svg viewBox="0 0 44 20" aria-hidden="true"><path d="M10 1a9 9 0 1 0 8.5 12H26v4h5v-4h4v5h6V8H18.500A9 9 0 0 0 10 1Zm-1 6a3 3 0 1 1 0 6 3 3 0 0 1 0-6Z" fill-rule="evenodd"/></svg>';
    const keys = `<div class="stack"><h2>${work} of 12 keys work. Any 7 open the count.</h2><p>Neither campaign has seven, even together. Tap a key to lose it.</p>
      <div class="keys">${S.holders.map((h, i) => `<button data-a="key" data-i="${i}" aria-pressed="${h.lost}" ${S.phase === 'done' ? 'disabled' : ''}>${key}<span>${esc(h.name)}${h.lost ? ', lost' : ''}</span></button>`).join('')}</div></div>`;
    let top;
    if (r) {
      const best = Math.max(...r.counts), total = r.counts.reduce((a, b) => a + b, 0), win = S.choices[r.counts.indexOf(best)];
      const need = Math.max(1, Math.ceil((r.margin + 1) / 2)), miss = (1 - need / total) ** r.tests, want = Math.ceil(Math.log(.05) / Math.log(1 - need / total));
      top = `<h1>${r.verdict === 'rerun' ? 'This vote has to be redone on paper' : r.verdict === 'tie' ? 'It’s a tie' : `${esc(win)} wins, ${best} to ${Math.max(...r.counts.filter((_, i) => i !== r.counts.indexOf(best)))}`}</h1>
        <div class="res">${S.choices.map((c, i) => `<div><span>${esc(c)}</span><i style="width:${100 * r.counts[i] / best}%"></i><span class="n">${r.counts[i]}</span></div>`).join('')}</div>
        ${r.verdict === 'rerun' ? `<div class="note bad"><b>${r.failed} of ${r.tests} test votes were stored as a different choice</b><span>That points to about ${r.projected} altered ballots. Each one can move the margin by two, and the margin is only ${r.margin}. The paper vote is due within 30 days.</span></div>`
          : r.failed ? `<div class="note bad"><b>${r.failed} of ${r.tests} test votes failed</b><span>That points to about ${r.projected} altered ballots, too few to change a margin of ${r.margin}.</span></div>`
          : r.verdict === 'stands' ? `<div class="note"><b>${r.tests} clean test votes are weak evidence here</b><span>Changing ${plural(need, 'ballot')} would be enough to flip this result. If that had happened, ${r.tests} random tests would miss it at least ${Math.round(miss * 100)}% of the time. ${want} tests would cut that to 5%.</span></div>` : ''}`;
    } else if (S.phase === 'voting') top = `<h1>Nobody can count yet</h1><p>${S.day < S.days ? `Voting runs until day ${S.days}. Until then the ballots stay sealed, even for the people who hold the keys.` : 'This is the last day of voting.'}</p>
        <div class="row"><button data-a="${S.day < S.days ? 'skip' : 'close'}">${S.day < S.days ? 'Skip to the last day' : 'Close voting and count'}</button></div>`;
    else top = `<h1>${U.running ? 'Counting' : 'The count is waiting'}</h1>${U.err ? `<div class="note bad"><b>The count can’t go on</b><span>${esc(U.err[0].toUpperCase() + U.err.slice(1))}. Find a lost key below, then try again.</span></div>` : ''}${U.running ? '' : '<div><button data-a="run">Go on with the count</button></div>'}`;
    const label = { record: 'The record is whole', keys: 'The keys are sound', draws: 'One token per member', ballots: 'Every ballot is well formed', tests: 'Test votes', shuffles: 'The shuffles were fair', repeats: 'Only the newest votes count', tokens: 'Every vote has a genuine token', count: 'The count adds up', rule: 'The redo rule was followed' };
    const mark = c => !c ? '' : c.ok === true ? '<span class="y" aria-label="passed">✓</span>' : c.ok === false ? '<b class="bad" aria-label="failed">✗</b>' : '<span class="small" aria-label="not reached">–</span>';
    const both = U.checks && U.go, agree = both && U.checks.every((c, i) => c.ok === U.go[i].ok && c.detail === U.go[i].detail);
    const check = r ? `<div class="stack"><h2>Count it again yourself</h2><p>Two programs in different languages redo every check from the public record alone. The Go one is a 6 MB download.</p>
      <div class="row"><button data-a="check" ${U.goMsg ? 'disabled' : ''}>Run both checks</button><button class="alt" data-a="save" id="save" ${U.save ? '' : 'hidden'}>Save the record</button><span class="small" id="gomsg" role="status">${esc(U.goMsg)}</span></div>${U.err ? `<p class="bad">${esc(U.err)}</p>` : ''}
      ${both ? `<p><b>${agree && U.checks.every(c => c.ok) ? 'Both programs agree on all ten checks.' : agree ? 'Both programs found the same problem.' : 'The two programs disagree. Trust neither until someone finds out why.'}</b></p>` : ''}
      ${U.checks ? `<table class="checks"><thead><tr><th>Check</th><th>Rust</th><th>Go</th></tr></thead><tbody>${U.checks.map((c, i) => `<tr><td>${label[c.id]}<small>${esc(c.detail)}</small></td><td>${mark(c)}</td><td>${mark(U.go?.[i])}</td></tr>`).join('')}</tbody></table>` : ''}</div>` : '';
    return `<div class="wrap"><div class="two"><div class="stack" style="gap:18px">${top}${r ? check : keys}</div><div class="stack"><h2>${r ? 'How it was counted' : 'How the count works'}</h2>${steps}${r ? '<div><button class="alt" data-a="restart">Start a new vote</button></div>' : ''}</div></div></div>`;
  },

  attacks() {
    const list = [['ghost', 'Vote again behind your back', 'Malware keeps your token and votes again later.'], ['hijack', 'Steal a token from the record', 'Copy someone’s sealed token and attach a new vote.'], ['twice', 'Draw two tokens', 'A member uses their ID a second time.'], ['mint', 'Invent a voter', 'Both campaigns’ auditors sign a token for nobody.'], ['edit', 'Change a stored ballot', 'Whoever runs the record swaps one ballot.'], ['delete', 'Delete a stored ballot', 'Whoever runs the record removes one.'], ['peek', 'Open votes early', 'Both campaigns pool all their keys.'], ['mixer', 'Swap a vote in the shuffle', 'A shuffler slips in one of their own.'], ['liar', 'Hand in a false key', 'A key-holder tries to spoil the count.'], ['count', 'Announce a false count', 'Officials swap the top two numbers.']];
    const li = ([k, t, d]) => { const o = U.out[k]; return `<li><div><h3>${t}</h3><p>${d}</p></div><button class="alt" data-a="try" data-k="${k}" aria-label="Try: ${t}" ${k === 'count' && S.phase !== 'done' ? 'disabled' : ''}>Try it</button>${o ? `<div class="note out ${o.stopped ? '' : 'bad'}" role="status"><b>${o.stopped ? 'Stopped' : 'Not stopped'}</b><span>${esc(o.text)}</span></div>` : k === 'count' && S.phase !== 'done' ? '<p class="small out">Finish the count first.</p>' : ''}</li>`; };
    const open = S.phase === 'voting', bad = S.tests.filter(t => t.shown !== t.expect).length;
    return `<div class="wrap"><div class="two"><div class="stack"><h1>Try to cheat</h1><p>Each attack runs for real on a copy of this election, so nothing here spoils your vote.</p><div><button data-a="all">Try them all</button></div><ul class="att">${list.map(li).join('')}</ul></div>
      <div class="stack"><h2>Trouble in the real election</h2><p>These change the vote you’re in.</p><ul class="att">
      <li><div><h3>Ship a bad app update</h3><p>Every member’s phone now seals Reject, whatever they pick.</p></div><button class="${S.badApp ? 'alt' : 'red'}" data-a="bad" ${open ? '' : 'disabled'}>${S.badApp ? 'Undo' : 'Ship it'}</button>
        <div class="note out ${bad ? 'bad' : ''}"><b>${bad ? `${bad} of ${S.tests.length} test votes came back wrong` : `${plural(S.tests.length, 'test vote')} so far, all right`}</b><span>${plural(S.reports, 'report')} from voters. ${S.badApp ? 'Go forward a day or two to see it caught.' : 'Auditors keep opening random cards and voting with them, and the record’s own hash picks the choice.'}</span></div></li>
      <li><div><h3>Take the service down</h3><p>Nobody can vote for the rest of today.</p></div><button class="red" data-a="outage" ${open && !S.down && S.day < S.days ? '' : 'disabled'}>${S.down ? 'Down' : 'Take down'}</button></li>
      <li><div><h3>Lose some keys</h3><p>Five of twelve can go. A sixth stops the count.</p></div><button class="alt" data-a="go" data-t="count">Keys</button></li></ul></div></div></div>`;
  },

  limits() {
    const n = f => Math.ceil(Math.log(.05) / Math.log(1 - f / 2));
    const a = [['Every party runs on your device', 'The auditors, key-holders and shufflers keep separate secrets in the code, but it’s one page. A real vote needs separate organizations on their own servers.'],
      ['Nobody outside has reviewed it', 'The checks pass and the attacks fail, but that isn’t a security audit or a formal proof. Both count checkers also have the same author, and a real vote needs unrelated teams. Don’t use this for one.'],
      ['One dealer makes the auditors’ key', 'It makes the signing key whole, splits it five ways and forgets it. For real use, that step needs its own ceremony or a different kind of signature.'],
      ['The print office knows every code', 'Together with one auditor, it could learn how a card voted. It wouldn’t know whose card, because sealed envelopes are shuffled before mailing.'],
      ['Forced voting isn’t fully solved', 'Someone who keeps your phone or card until voting ends can still control your vote. And if they make you vote 37 times, they can look for a group of 38 in the count.'],
      ['Timing can give you away', 'If you draw a token and vote in the same minute, an auditor could guess the ballot is yours. They still couldn’t open it.'],
      ['The panic PIN is left out', 'A fake vote would have to show the right codes too, and then a right code would no longer prove that your vote counts.']];
    const b = [['Each vote needs a new line on the card', 'With re-voting and one fixed code per choice, malware could show you the right code and then vote again unseen. Now every vote needs a cast key that exists only on paper.'],
      ['An altered ballot counts twice in the redo rule', 'It takes a vote from one side and gives it to the other. So the rerun starts when altered ballots reach half the margin, not all of it.']];
    const item = ([h, p]) => `<div><h3>${h}</h3><p>${p}</p></div>`;
    return `<div class="wrap" style="gap:30px"><h1>What this doesn’t prove</h1><div class="lims">${a.map(item).join('')}</div>
      <h2>What changed from the plan</h2><div class="lims">${b.map(item).join('')}</div>
      <div class="stack"><h2>Test votes a real election would need</h2><p>To have a 95% chance of catching tampering big enough to flip the result. The number depends on the margin and hardly at all on how many people vote.</p>
      <div class="res">${[.2, .1, .05, .02, .01].map(f => `<div style="grid-template-columns:104px 1fr 56px"><span>${f * 100}% margin</span><i style="width:${100 * n(f) / n(.01)}%;opacity:1"></i><span class="n" style="font-size:20px">${n(f)}</span></div>`).join('')}</div></div></div>`;
  }
};

function draw(keep) {
  if (!S) return;
  const t = tab(), y = main.scrollTop, f = document.activeElement?.closest('[data-a],input');
  const again = f && (f.id ? '#' + f.id : `[data-a="${f.dataset.a}"]${f.dataset.i ? `[data-i="${f.dataset.i}"]` : f.dataset.k ? `[data-k="${f.dataset.k}"]` : ''}`);
  main.innerHTML = views[t]();
  main.scrollTop = keep ? y : 0;
  if (again) main.querySelector(again)?.focus({ preventScroll: true });
  document.querySelectorAll('nav a').forEach(a => a.hash === '#' + t ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  const open = S.phase === 'voting';
  $('#when').textContent = open ? `Day ${S.day} of ${S.days}` : S.phase === 'done' ? 'Counted' : 'Counting';
  $('#next').hidden = !open || S.day === S.days;
  const out = new Set(U.lines.filter(l => l.kind === 'outage').map(l => l.day));
  $('#days').innerHTML = Array.from({ length: S.days }, (_, i) => `<i class="${out.has(i + 1) ? 'out' : open && i + 1 === S.day ? 'now' : !open || i < S.day ? 'on' : ''}"></i>`).join('');
}

// ---- actions -------------------------------------------------------------
async function count() {
  U.err = ''; U.running = true;
  try {
    while (S.phase !== 'done') { const t = wait(180); await act('count_step'); draw(true); await t; }
  } catch (e) { U.err = e.message; }
  U.running = false;
}
let goWorker;
function goCheck(record) {
  return new Promise((ok, no) => {
    goWorker ||= new Worker(url('checker.js'));
    const say = t => { U.goMsg = t; const m = $('#gomsg'); if (m) m.textContent = t; };
    goWorker.onerror = e => { e.preventDefault(); goWorker = null; no(new Error('The Go checker did not load.')); };
    goWorker.onmessage = ({ data: d }) => d.out ? ok(d.out) : d.err ? no(new Error(d.err)) : say(d.checking ? 'The Go checker is counting.' : `Loading the Go checker, ${(d.got / 1e6).toFixed(1)} MB`);
    goWorker.postMessage({ url: url('checker.wasm'), record });
  });
}
const does = {
  go: b => { location.hash = b.dataset.t; return 'skip'; },
  async draw() { await act('draw'); U.alert = S.day; },
  async cast() {
    if (U.pick === null) return;
    await act('cast', U.pick, U.bug ? (U.pick === 1 ? 0 : 1) : U.pick);
    U.stage = 'code'; U.alert = false;
  },
  async same() {
    const v = S.me.votes.at(-1);
    if (v.shown === v.expect) U.stage = 'stored';
    else U.err = `Look again. Line ${v.line + 1} under ${S.choices[v.pick]} says ${v.expect}, and the phone shows ${v.shown}.`;
  },
  async differs() {
    const v = S.me.votes.at(-1);
    if (v.shown !== v.expect) { await act('report'); U.stage = 'wrong'; }
    else U.err = `Look again. Line ${v.line + 1} under ${S.choices[v.pick]} also says ${v.expect}.`;
  },
  again() { U.stage = 'pick'; U.pick = null; },
  clean() { U.stage = 'pick'; U.bug = false; },
  async next() { await act('next_day'); if (U.stage !== 'code') { U.stage = 'pick'; U.pick = null; } U.alert = false; },
  async skip() { while (S.day < S.days) { await act('next_day'); draw(true); } },
  async close() { await act('next_day'); await act('count_step'); draw(); await count(); },
  run: count,
  async key(b) { const i = +b.dataset.i; await act('set_key', i, !S.holders[i].lost); return 'keep'; },
  filter(b) { U.filter = b.dataset.k; return 'keep'; },
  async sel(b) { U.sel = +b.dataset.i; const e = await call('entry', U.sel); U.raw = e.length > 1500 ? e.slice(0, 1500) + `… and ${(e.length - 1500).toLocaleString()} more characters` : e; return 'detail'; },
  async try(b) { U.out[b.dataset.k] = await call('attack', b.dataset.k); return 'keep'; },
  async all() { for (const k of ['ghost', 'hijack', 'twice', 'mint', 'edit', 'delete', 'peek', 'mixer', 'liar', ...(S.phase === 'done' ? ['count'] : [])]) { U.out[k] = await call('attack', k); draw(true); } return 'keep'; },
  async bad() { await act('bad_app', !S.badApp); return 'keep'; },
  async outage() { await act('outage'); return 'keep'; },
  async check() {
    U.checks = U.go = null; U.goMsg = 'Checking.'; draw(true);
    try { U.checks = await call('verify'); draw(true); U.go = await goCheck(await call('record')); U.goMsg = ''; }
    catch (e) { U.goMsg = ''; U.err = e.message; }
    return 'keep';
  },
  async save() { try { await U.save.save({ filename: 'public-record.json', data: await call('record') }); } catch {} return 'keep'; },
  async restart() { const s = U.save; fresh(); U.save = s; await call('make_keys'); await act('start', Date.now() / 1000); await act('next_day'); await act('next_day'); location.hash = 'vote'; }
};
document.addEventListener('click', async ev => {
  const b = ev.target.closest('button[data-a]');
  if (!b || busy || !S) return;
  busy = true; b.disabled = true; U.err = '';
  let r;
  try { r = await does[b.dataset.a](b); }
  catch (e) { U.err = e.message[0].toUpperCase() + e.message.slice(1) + '.'; }
  busy = false; b.disabled = false;
  if (r === 'skip') return;
  draw(r === 'keep' || r === 'detail');
  if (r === 'detail' && innerWidth < 900) $('#detail')?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
});
document.addEventListener('change', ({ target: t }) => {
  if (t.name === 'pick') { U.pick = +t.value; $('[data-a=cast]').disabled = false; }
  if (t.id === 'bug') U.bug = t.checked;
});
addEventListener('hashchange', () => { U.err = S?.phase === 'counting' ? U.err : ''; draw(); });
boot().catch(e => { $('#stage').textContent = `Setup stopped: ${e.message}. Reload the page to try again.`; });
self.claude?.use?.('downloads').then(d => { U.save = d; const b = $('#save'); if (b && d) b.hidden = false; }).catch(() => {});
}
