# Third-party notices

The [MIT license](LICENSE) covers original TraceGuard AI material. This source release includes a small ATT&CK catalog and screenshots. Dependencies are installed separately. No compiled application, Docker image, model weights or package cache is distributed here. Keep applicable upstream notices when redistributing a build.

## Included reference data and visuals

- [Enterprise MITRE ATT&CK® v20.1](https://attack.mitre.org/resources/versions/) supplies the identifiers, names, versions and tactics in [the local excerpt](backend/app/attack_catalog.json). TraceGuard maintains the local mappings and classifications. ATT&CK is a registered trademark of The MITRE Corporation. [Full license, copyright and disclaimers](licenses/MITRE-ATTACK.txt).
- © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
- The screenshots show [Lucide](https://lucide.dev/) icons with Feather-derived portions by Cole Bemis and contributions from the Lucide community. [ISC and MIT notices](licenses/Lucide.txt).
- The dashboard uses [Inter](https://rsms.me/inter/) by the Inter Project Authors through Fontsource. [SIL Open Font License 1.1](licenses/Inter.txt).

## External components

The optional lab helper references the [Wazuh Docker distribution](https://github.com/wazuh/wazuh-docker/tree/v4.14.11) under its upstream GPLv2 terms. Refer to each component's terms before distributing images or upstream configuration. The checked-in lab configuration and handwritten mock fixture are local project files. [Ollama](https://github.com/ollama/ollama) is optional. Model tags do not establish license terms. Review the selected model's own terms separately. Windows, WSL, Ubuntu, Chrome, Node.js, Python and Docker Desktop are separately obtained runtimes or tools. No affiliation or endorsement is implied.

## Python distribution metadata

The 22 [locked Python packages](backend/requirements.lock) were checked against the installed wheel metadata. Names below correspond to those exact pins.

| Declared terms | Packages |
| --- | --- |
| MIT | annotated-doc, annotated-types, anyio, fastapi, h11, iniconfig, pluggy, pydantic, pydantic_core, pytest, typing-inspection |
| BSD-3-Clause | click, httpcore, httpx, idna, starlette, uvicorn |
| BSD-2-Clause | Pygments |
| Apache-2.0 | opentelemetry-api |
| Apache-2.0 OR BSD-2-Clause | packaging |
| MPL-2.0 | certifi |
| PSF-2.0 | typing_extensions |

## JavaScript distribution metadata

All 284 dependency entries in [package-lock.json](frontend/package-lock.json) are grouped below by their declared package licenses. Identical package/version pairs appear once. The list includes test tooling and optional platform binaries. Package metadata is a guide to the upstream notices. It does not replace license files for any redistributed artifacts.

### 0BSD

`tslib@2.8.1`

### Apache-2.0

`aria-query@5.3.0`, `baseline-browser-mapping@2.11.44`, `detect-libc@2.1.2`, `expect-type@1.4.0`, `playwright-core@1.66.0`, `typescript@5.9.3`, `xml-name-validator@5.0.0`

### BSD-2-Clause

`entities@9.0.0`, `webidl-conversions@8.0.1`

### BSD-3-Clause

`d3-ease@3.0.2`, `source-map-js@1.3.0`, `tough-cookie@6.1.1`

### BlueOak-1.0.0

`graceful-fs@4.2.12`, `lru-cache@11.6.0`

### CC-BY-4.0

`caniuse-lite@1.0.30001833`

### CC0-1.0

`mdn-data@2.27.1`

### ISC

`d3-array@3.2.5`, `d3-color@3.1.1`, `d3-format@3.1.3`, `d3-interpolate@3.0.2`, `d3-path@3.1.1`, `d3-scale@4.0.3`, `d3-shape@3.2.1`, `d3-time-format@4.1.1`, `d3-time@3.1.1`, `d3-timer@3.0.2`, `electron-to-chromium@1.5.507`, `internmap@2.0.3`, `lru-cache@5.1.1`, `lucide-react@0.577.0`, `picocolors@1.1.1`, `saxes@6.0.0`, `semver@6.3.2`, `siginfo@2.0.0`, `yallist@3.1.1`

### MIT AND ISC AND BSD-3-Clause

`victory-vendor@38.2.0`

### MIT

`@acemir/cssom@0.9.33`, `@asamuzakjp/css-color@4.1.2`, `@asamuzakjp/dom-selector@6.8.1`, `@asamuzakjp/nwsapi@2.3.9`, `@babel/code-frame@7.29.17`, `@babel/compat-data@7.29.17`, `@babel/core@7.29.19`, `@babel/generator@7.29.19`, `@babel/helper-compilation-targets@7.29.17`, `@babel/helper-globals@7.29.17`, `@babel/helper-module-imports@7.29.17`, `@babel/helper-module-transforms@7.29.17`, `@babel/helper-plugin-utils@7.29.17`, `@babel/helper-string-parser@7.29.17`, `@babel/helper-validator-identifier@7.29.17`, `@babel/helper-validator-option@7.29.17`, `@babel/helpers@7.29.19`, `@babel/parser@7.29.19`, `@babel/plugin-transform-react-jsx-self@7.29.7`, `@babel/plugin-transform-react-jsx-source@7.29.7`, `@babel/runtime@7.29.19`, `@babel/template@7.29.17`, `@babel/traverse@7.29.18`, `@babel/types@7.29.18`, `@csstools/css-calc@3.4.4`, `@csstools/css-color-parser@4.2.8`, `@csstools/css-parser-algorithms@4.0.3`, `@csstools/css-tokenizer@4.0.3`, `@emnapi/core@1.11.3`, `@emnapi/runtime@1.11.3`, `@emnapi/wasi-threads@1.2.3`, `@esbuild/aix-ppc64@0.28.2`, `@esbuild/android-arm64@0.28.2`, `@esbuild/android-arm@0.28.2`, `@esbuild/android-x64@0.28.2`, `@esbuild/darwin-arm64@0.28.2`, `@esbuild/darwin-x64@0.28.2`, `@esbuild/freebsd-arm64@0.28.2`, `@esbuild/freebsd-x64@0.28.2`, `@esbuild/linux-arm64@0.28.2`, `@esbuild/linux-arm@0.28.2`, `@esbuild/linux-ia32@0.28.2`, `@esbuild/linux-loong64@0.28.2`, `@esbuild/linux-mips64el@0.28.2`, `@esbuild/linux-ppc64@0.28.2`, `@esbuild/linux-riscv64@0.28.2`, `@esbuild/linux-s390x@0.28.2`, `@esbuild/linux-x64@0.28.2`, `@esbuild/netbsd-arm64@0.28.2`, `@esbuild/netbsd-x64@0.28.2`, `@esbuild/openbsd-arm64@0.28.2`, `@esbuild/openbsd-x64@0.28.2`, `@esbuild/openharmony-arm64@0.28.2`, `@esbuild/sunos-x64@0.28.2`, `@esbuild/win32-arm64@0.28.2`, `@esbuild/win32-ia32@0.28.2`, `@esbuild/win32-x64@0.28.2`, `@exodus/bytes@1.16.0`, `@jridgewell/gen-mapping@0.3.13`, `@jridgewell/remapping@2.3.5`, `@jridgewell/resolve-uri@3.1.3`, `@jridgewell/sourcemap-codec@1.6.0`, `@jridgewell/trace-mapping@0.3.31`, `@napi-rs/wasm-runtime@1.2.2`, `@reduxjs/toolkit@2.16.0`, `@rolldown/pluginutils@1.0.0-rc.3`, `@rollup/rollup-android-arm-eabi@4.71.0`, `@rollup/rollup-android-arm64@4.71.0`, `@rollup/rollup-android-x64@4.71.0`, `@rollup/rollup-darwin-arm64@4.71.0`, `@rollup/rollup-darwin-x64@4.71.0`, `@rollup/rollup-freebsd-arm64@4.71.0`, `@rollup/rollup-freebsd-x64@4.71.0`, `@rollup/rollup-linux-arm-gnueabihf@4.71.0`, `@rollup/rollup-linux-arm-musleabihf@4.71.0`, `@rollup/rollup-linux-arm64-gnu@4.71.0`, `@rollup/rollup-linux-arm64-musl@4.71.0`, `@rollup/rollup-linux-loong64-gnu@4.71.0`, `@rollup/rollup-linux-loong64-musl@4.71.0`, `@rollup/rollup-linux-ppc64-gnu@4.71.0`, `@rollup/rollup-linux-ppc64-musl@4.71.0`, `@rollup/rollup-linux-riscv64-gnu@4.71.0`, `@rollup/rollup-linux-riscv64-musl@4.71.0`, `@rollup/rollup-linux-s390x-gnu@4.71.0`, `@rollup/rollup-linux-x64-gnu@4.71.0`, `@rollup/rollup-linux-x64-musl@4.71.0`, `@rollup/rollup-openbsd-x64@4.71.0`, `@rollup/rollup-openharmony-arm64@4.71.0`, `@rollup/rollup-win32-arm64-msvc@4.71.0`, `@rollup/rollup-win32-ia32-msvc@4.71.0`, `@rollup/rollup-win32-x64-gnu@4.71.0`, `@rollup/rollup-win32-x64-msvc@4.71.0`, `@standard-schema/spec@1.1.0`, `@standard-schema/utils@0.3.0`, `@tailwindcss/node@4.3.5`, `@tailwindcss/oxide-android-arm64@4.3.5`, `@tailwindcss/oxide-darwin-arm64@4.3.5`, `@tailwindcss/oxide-darwin-x64@4.3.5`, `@tailwindcss/oxide-freebsd-x64@4.3.5`, `@tailwindcss/oxide-linux-arm-gnueabihf@4.3.5`, `@tailwindcss/oxide-linux-arm64-gnu@4.3.5`, `@tailwindcss/oxide-linux-arm64-musl@4.3.5`, `@tailwindcss/oxide-linux-x64-gnu@4.3.5`, `@tailwindcss/oxide-linux-x64-musl@4.3.5`, `@tailwindcss/oxide-wasm32-wasi@4.3.5`, `@tailwindcss/oxide-win32-arm64-msvc@4.3.5`, `@tailwindcss/oxide-win32-x64-msvc@4.3.5`, `@tailwindcss/oxide@4.3.5`, `@tailwindcss/vite@4.3.5`, `@testing-library/dom@10.4.2`, `@testing-library/react@16.3.3`, `@tybys/wasm-util@0.10.3`, `@types/aria-query@5.0.4`, `@types/babel__core@7.20.5`, `@types/babel__generator@7.27.1`, `@types/babel__template@7.4.4`, `@types/babel__traverse@7.28.0`, `@types/chai@5.2.3`, `@types/d3-array@3.2.2`, `@types/d3-color@3.1.3`, `@types/d3-ease@3.0.2`, `@types/d3-interpolate@3.0.4`, `@types/d3-path@3.1.1`, `@types/d3-scale@4.0.9`, `@types/d3-shape@3.2.0`, `@types/d3-time@3.0.4`, `@types/d3-timer@3.0.2`, `@types/deep-eql@4.0.2`, `@types/estree@1.0.11`, `@types/react-dom@19.3.0`, `@types/react@19.3.4`, `@types/use-sync-external-store@0.0.6`, `@vitejs/plugin-react@5.2.0`, `@vitest/expect@4.1.12`, `@vitest/mocker@4.1.12`, `@vitest/pretty-format@4.1.12`, `@vitest/runner@4.1.12`, `@vitest/snapshot@4.1.12`, `@vitest/spy@4.1.12`, `@vitest/utils@4.1.12`, `agent-base@7.1.4`, `ansi-regex@5.0.1`, `ansi-styles@5.2.0`, `assertion-error@2.0.1`, `bidi-js@1.1.0`, `browserslist@4.29.6`, `chai@6.3.0`, `convert-source-map@2.0.0`, `css-tree@3.2.1`, `cssstyle@5.3.7`, `csstype@3.2.4`, `data-urls@6.0.1`, `debug@4.4.3`, `decimal.js-light@2.5.1`, `decimal.js@10.6.0`, `dequal@2.0.3`, `dom-accessibility-api@0.5.16`, `enhanced-resolve@5.27.2`, `es-module-lexer@2.3.2`, `es-toolkit@1.54.0`, `esbuild@0.28.2`, `escalade@3.2.0`, `estree-walker@3.0.3`, `eventemitter3@5.0.4`, `fdir@6.5.0`, `fsevents@2.3.3`, `gensync@1.0.0-beta.2`, `html-encoding-sniffer@6.0.0`, `http-proxy-agent@7.0.2`, `https-proxy-agent@7.0.6`, `immer@11.2.14`, `is-potential-custom-element-name@1.0.1`, `jiti@2.7.0`, `js-tokens@4.0.0`, `jsdom@27.4.0`, `jsesc@3.1.0`, `json5@2.2.3`, `lz-string@1.5.0`, `magic-string@0.30.21`, `magic-string@1.5.0`, `ms@2.1.3`, `nanoid@3.3.20`, `node-releases@2.0.69`, `obug@2.2.1`, `parse5@8.1.1`, `pathe@2.0.3`, `picomatch@4.0.7`, `postcss@8.5.35`, `prettier@3.10.3`, `pretty-format@27.5.1`, `punycode@2.3.1`, `react-dom@19.3.1`, `react-is@17.0.2`, `react-is@19.3.1`, `react-redux@9.3.1`, `react-refresh@0.18.0`, `react@19.3.1`, `recharts@3.11.3`, `redux-thunk@3.1.0`, `redux@5.0.1`, `require-from-string@2.0.2`, `reselect@5.2.0`, `rollup@4.71.0`, `scheduler@0.28.0`, `stackback@0.0.2`, `std-env@4.3.0`, `symbol-tree@3.2.4`, `tailwindcss@4.3.5`, `tapable@2.3.6`, `tiny-invariant@1.3.3`, `tinybench@2.9.0`, `tinyexec@1.5.1`, `tinyglobby@0.2.17`, `tinyrainbow@3.2.1`, `tldts-core@7.6.8`, `tldts@7.6.8`, `tr46@6.0.0`, `update-browserslist-db@1.4.0`, `use-sync-external-store@1.7.0`, `vite@7.3.8`, `vitest@4.1.12`, `w3c-xmlserializer@5.0.0`, `whatwg-mimetype@4.0.0`, `whatwg-mimetype@5.0.0`, `whatwg-url@15.1.0`, `why-is-node-running@2.3.0`, `ws@8.23.2`, `xmlchars@2.2.0`

### MIT-0

`@csstools/color-helpers@6.1.3`, `@csstools/css-syntax-patches-for-csstree@1.1.17`

### MPL-2.0

`lightningcss-android-arm64@1.33.0`, `lightningcss-darwin-arm64@1.33.0`, `lightningcss-darwin-x64@1.33.0`, `lightningcss-freebsd-x64@1.33.0`, `lightningcss-linux-arm-gnueabihf@1.33.0`, `lightningcss-linux-arm64-gnu@1.33.0`, `lightningcss-linux-arm64-musl@1.33.0`, `lightningcss-linux-x64-gnu@1.33.0`, `lightningcss-linux-x64-musl@1.33.0`, `lightningcss-win32-arm64-msvc@1.33.0`, `lightningcss-win32-x64-msvc@1.33.0`, `lightningcss@1.33.0`

### OFL-1.1

`@fontsource-variable/inter@5.3.2`
