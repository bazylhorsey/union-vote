// The second checker, written in Go. It gets the public record and nothing
// else. Loaded only when someone asks for a check.
importScripts('wasm_exec.js');
self.onmessage = async ({ data: { url, record } }) => {
  try {
    if (!self.ddcheck) {
      const res = await fetch(url), total = 6400000, parts = [];
      if (!res.ok) throw new Error('the Go checker did not load');
      let got = 0;
      for (const rd = res.body.getReader(); ;) {
        const { done, value } = await rd.read();
        if (done) break;
        parts.push(value); got += value.length;
        self.postMessage({ got, total });
      }
      const go = new Go();
      const m = await WebAssembly.instantiate(await new Blob(parts).arrayBuffer(), go.importObject);
      go.run(m.instance);
    }
    self.postMessage({ checking: true });
    self.postMessage({ out: JSON.parse(self.ddcheck(record)) });
  } catch (e) { self.postMessage({ err: String(e.message || e) }); }
};
