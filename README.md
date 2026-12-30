# SafeHex

A fast, privacy-first, offline-ready **archive, binary, and hex inspector** that runs entirely in your browser. Inspect suspicious archives without auto-extracting them, verify true magic bytes, decode common file headers read-only, visualize Shannon entropy, search hex/text patterns, extract readable strings, compare files with Binary Diff, scan with YARA-lite rules, and browse multi-gigabyte binaries — **zero uploads, zero auto-extraction, zero server storage**.

**Live Demo:** [safehex.netlify.app/](https://safehex.netlify.app/)

## Why SafeHex?

Unknown binaries, encrypted containers, and untrusted archives are sensitive and potentially risky. Online file analyzers require uploading files to a remote server, while blind extraction can expose your system to Zip-Slip paths or zip bombs. **SafeHex** performs every inspection step locally and read-only inside a dedicated Web Worker in browser memory using native Web APIs (`File.slice()`, `DataView`, and Web Workers) — and remains usable offline after the first load.

## Key Features

### 1. Zero-Extract Archive Inspection & Risk Analysis

- **Header-only inspection:** Reads ZIP Central Directory metadata only for `ZIP`, `JAR`, `APK`, `DOCX`, and `XLSX` containers — payloads are never decompressed automatically.
- **Heuristic risk detection:** Flags anomalies such as Zip-Slip paths and zip bombs with severity summaries (`Critical`, `High`, `Medium`, `Info`) and direct offset links into the Hex Inspector.
- **Interactive Archive Tree & opt-in extraction:** Filter entries by category (`All`, `Flagged`, `Files Only`, `Encrypted`) or path query, and optionally decompress a single entry inside the sandboxed Web Worker with a `100 MiB` safety cap, `CRC-32` verification, and a flattened, sanitized filename before downloading.
- **Built-in sample files & workspace guards:** Test immediately with **Try Sample Audit ZIP** or **Try Sample `.zkenc`**, drag & drop files anywhere on the window, dismiss modals with `Escape`, and rely on a navigation guard when leaving to **About** or reloading/closing the tab with an active file loaded.

### 2. Magic Signatures, Hashes & Read-Only Header Parsers

- **Magic byte detection:** Matches known signatures within the first 512 bytes (archives, `EXE/DLL`, `ELF`, `WASM`, `PDF`, `SQLite 3`, `JPEG / EXIF`, `PNG`, `.zkenc`, and more) with hex pattern, MIME type, description, and clickable offset.
- **Cryptographic hashes:** Toggleable `SHA-256` and `SHA-1` hash calculation with one-click copy (streams chunk-by-chunk above `64 MiB` to stay light on browser memory).
- **Read-only format parsers:**
  - **ZK File Encryptor (`.zkenc` v1):** Public 44-byte header (version, KDF, cipher suite, PBKDF2 iterations, chunk size, salt, nonce prefix, sealed metadata length); encrypted metadata remains sealed.
  - **Windows MZ/PE COFF:** `e_lfanew` pointer, PE32/PE32+ image format, target architecture, section count, compile timestamp, and characteristics.
  - **Linux / Android ELF:** Word size (`ELF32`/`ELF64`), byte order, object type, and target architecture.
  - **WebAssembly (`.wasm`):** Module preamble version.
  - **SQLite 3:** Page size, total pages, file change counter, and text encoding.
  - **PNG (`IHDR`):** Dimensions, bit depth, and color type.

### 3. Virtualized Hex Viewer, Byte Inspector & Binary Search

- **Paged `File.slice()` virtual grid:** Loads `4 KiB` (`4,096`-byte) slices on demand with a `128`-page cache (`MAX_CACHED_PAGES`) and a `10,000,000 px` virtual scroll clamp so multi-gigabyte files stay light on RAM without browser DOM clipping.
- **Offset navigation & keyboard controls:** Jump directly to hex (`0x1A4`) or decimal (`420`) offsets and navigate with `Arrow` keys, `PageUp`/`PageDown`, `Home`, and `End`.
- **Visual readability, range highlights & bookmarks:** Toggle uppercase/lowercase hex (`AA`/`aa`), view aligned hex and ASCII columns with byte-type coloring (`0x00` nulls, printable ASCII, non-printable bytes), highlight exact byte ranges when jumping from findings, signatures, or parsed header fields, and add/remove labeled, color-coded byte bookmarks via the **Byte Inspector** side panel.
- **Binary & text search:** Search raw **Hex** patterns (supporting `??` wildcards, e.g. `50 4B ?? 04` or `4D5A`) or **UTF-8** text bytes (up to `500` matches) with `Prev`/`Next` stepping and live match highlighting.

### 4. Shannon Entropy, Strings Extraction & Report Export

- **Entropy Bar:** Visualizes up to `256` entropy blocks alongside the overall score (`0.00–8.00`) to spot packed, compressed, or encrypted regions (runs automatically for files `≤ 32 MiB`, or on demand for larger files). Click any block to jump straight to that offset.
- **Strings Panel:** Extracts printable strings inside the Web Worker with configurable minimum length, scan limit, and result cap, plus one-click jumps to their exact offsets.
- **Report export:** Export inspection results as **JSON** or **Markdown (`.md`)** directly from the workspace header, including findings, hashes, entropy data, extracted strings, bookmarks, and YARA-lite scan summaries.

### 5. Binary Diff, YARA-lite & Offline Mode

- **Binary Diff:** Compare two local files inside the Web Worker to inspect detected differing byte regions and jump directly to corresponding offsets in the primary file.
- **YARA-lite rule scanning:** Scan files with built-in or imported custom JSON rules inside the Web Worker (with structured validation for invalid JSON), showing matched rule counts and clickable match offsets.
- **Offline Ready:** Once loaded, SafeHex continues to work offline while keeping all parsing, diffing, hashing, and rule scanning strictly inside browser memory.

## Tech Stack

- **[SvelteKit](https://svelte.dev) & Svelte 5** — Fine-grained reactivity (`runes`, `SvelteMap`, `SvelteSet`, `$state.snapshot`) for smooth virtualized scrolling, live byte inspection, and safe worker messaging.
- **TypeScript** — Type-safe binary parsers, worker message protocols, and risk rules.
- **[Tailwind CSS](https://tailwindcss.com)** — Clean, responsive workspace styled consistently across views.
- **Web File, DataView & Worker APIs** — Read-only client-side binary parsing, chunked hashing, diffing, rule scanning, and background processing.

## Project Structure

## Project Structure

```text
SafeHex/
├── src/
│   ├── lib/
│   │   ├── assets/
│   │   ├── components/
│   │   │   ├── ArchiveTree.svelte       # Archive entries, filters, risk badges & opt-in extract
│   │   │   ├── BinaryDiffPanel.svelte   # Two-file binary diff comparison & region jumps
│   │   │   ├── ByteInspector.svelte     # Selected offset byte decoder & bookmarks
│   │   │   ├── EntropyBar.svelte        # Shannon entropy block visualizer
│   │   │   ├── HexViewer.svelte         # Virtualized 4 KiB paged hex & ASCII grid
│   │   │   ├── StringsPanel.svelte      # Printable strings extractor & viewer
│   │   │   └── YaraLitePanel.svelte     # Built-in & custom JSON YARA-lite rule scanner
│   │   ├── types/
│   │   │   └── inspector.ts             # Shared inspection, parser & worker types
│   │   ├── utils/
│   │   │   ├── entropy.ts               # Entropy calculation & classification
│   │   │   ├── format.ts                # Formatters, exports & demo sample builders
│   │   │   ├── headerParsers.ts         # Read-only .zkenc/PE/ELF/WASM/SQLite/PNG parsers
│   │   │   ├── riskRules.ts             # Severity summaries & filename sanitization
│   │   │   ├── signatures.ts            # Magic bytes & hex/text search query parsers
│   │   │   ├── streamingHash.ts         # Chunked SHA-256/SHA-1 streaming hash helper
│   │   │   └── yaraLite.ts              # YARA-lite rule validation & scanner
│   │   ├── workers/
│   │   │   └── inspector.worker.ts      # Background sandbox Web Worker
│   │   └── index.ts
│   ├── routes/
│   │   ├── about/
│   │   │   └── +page.svelte             # About & tech credits page
│   │   ├── +layout.svelte               # Navigation bar & layout shell
│   │   ├── +layout.ts                   # Root layout options
│   │   ├── +page.svelte                 # Main SafeHex inspector workspace
│   │   └── layout.css
│   ├── service-worker/
│   │   ├── index.ts                     # Offline caching service worker
│   │   └── tsconfig.json                # TypeScript config for service worker
│   ├── app.d.ts
│   └── app.html
└── static/
    ├── manifest.webmanifest             # Web app manifest
    └── robots.txt
```

## Getting Started

### Prerequisites

- Node.js and `npm`

### Local Development

```bash
# 1. Clone the repository
git clone [https://github.com/bagassatriapambudi/SafeHex.git](https://github.com/bagassatriapambudi/SafeHex.git)
cd SafeHex

# 2. Install dependencies
npm install

# 3. Start the development server
npm run dev
```

### Type Check, Lint & Production Build

```bash
npx svelte-kit sync && npx svelte-check && npx eslint . && npm run build
```

Preview the production build locally:

```bash
npm run preview
```

## License

This project is open source under the **MIT License**. See the `LICENSE` file for details.
