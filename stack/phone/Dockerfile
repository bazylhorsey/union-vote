# The voter's side: Rust compiled to WebAssembly, and TypeScript around it.
# Built from the root of the repository, because it uses the Rust library there.
FROM rust:1 AS rust
RUN rustup target add wasm32-unknown-unknown \
 && case "$(uname -m)" in \
      x86_64) sum=98086fb6ceb07d67906c476c7d1ea86fa1a0c6b8ccf5d1023acdaf7088fec862 ;; \
      aarch64) sum=7fee020e871fe4dc66dbda572e7a12f3d7d8178e026f7f287802d0c44daf5b42 ;; \
    esac \
 && curl -fsSL -o /tmp/w.tgz "https://github.com/rustwasm/wasm-bindgen/releases/download/0.2.131/wasm-bindgen-0.2.131-$(uname -m)-unknown-linux-musl.tar.gz" \
 && echo "$sum  /tmp/w.tgz" | sha256sum -c - && tar xzf /tmp/w.tgz -C /usr/local/bin --strip-components=1
COPY core /src/core
COPY stack/phone/core /src/stack/phone/core
WORKDIR /src/stack/phone/core
RUN cargo build -q --locked --release --target wasm32-unknown-unknown \
 && wasm-bindgen --target web --out-dir /out target/wasm32-unknown-unknown/release/phonecore.wasm

FROM node:22 AS build
RUN git clone -q --depth 1 --branch crypto-primitives-ts-1.6.2.1 -c advice.detachedHead=false https://gitlab.com/swisspost-evoting/crypto-primitives/crypto-primitives-ts.git /src/vendor/crypto-primitives-ts \
 && cd /src/vendor/crypto-primitives-ts && npm ci --silent && npm run --silent build
WORKDIR /src
COPY stack/phone/package.json stack/phone/package-lock.json ./
RUN npm ci --silent
COPY stack/phone/tsconfig.json stack/phone/build.mjs ./
COPY stack/phone/src src
COPY --from=rust /out core-js
RUN npm run --silent check && npm run --silent build

FROM node:22-slim
COPY --from=build /src/dist /app
ENTRYPOINT ["node", "/app/election.cjs"]
CMD ["web"]
