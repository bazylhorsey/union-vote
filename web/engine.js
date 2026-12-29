// Runs the election off the page's main thread, so the page stays smooth.
// Also works as a plain script if workers are not available.
{
  let demo;
  const boot = async url => { if (!demo) { await wasm_bindgen({ module_or_path: url }); demo = new wasm_bindgen.Demo(); } };
  const run = async (cmd, args) => {
    if (cmd === 'boot') return boot(args[0]);
    const r = demo[cmd](...args);
    return r === undefined || cmd === 'record' || cmd === 'entry' ? r : JSON.parse(r);
  };
  if (typeof document === 'undefined') {
    importScripts('ddcore.js');
    self.onmessage = async ({ data: { id, cmd, args } }) => {
      try { self.postMessage({ id, out: await run(cmd, args) }); }
      catch (e) { self.postMessage({ id, err: String(e.message || e) }); }
    };
  } else self.engineHere = run;
}
