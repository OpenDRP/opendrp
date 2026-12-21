import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { Plugin } from "vite";

const projectHash = "48255018b41fc0e965b1115af7e6779bc218bb8a6747d561da800d5022622aa2";
const requiredSources = ["shadcn-ui", "heroicons", "react-hot-toast"];
const helpers = ["vite", "esbuild", "rollup"];
const noticeFile = "THIRD_PARTY_NOTICES.txt";

type LockEntry = { version: string; dev?: boolean; optional?: boolean };
type Supplement = { file: string; source: string; reason: string };
type Registry = {
  credits: Record<string, string>;
  supplements: Record<string, Supplement>;
  adaptations: Record<string, Supplement & { id: string }>;
  embedded: Record<string, string[]>;
  sha256: Record<string, string>;
};
type Source = {
  id: string; name: string; source: string; revision: string; text: string;
  changes: string; targets: string[]; sha256: string; paths: string[];
};
type Notice = { id: string; path: string; sha256: string; text: string; origin: string };
type Resources = Record<string, string[]>;

function read(file: string) {
  return readFileSync(file, "utf8");
}

function checked(id: string, path: string, text: string, sha256: string, origin: string): Notice {
  if (!text.trim() || createHash("sha256").update(text).digest("hex") !== sha256) {
    throw new Error(`${id}: missing or unreviewed license text (SHA-256)`);
  }
  return { id, path, sha256, text, origin };
}

function supplementalText(root: string, file: string) {
  if (!/^[\w-]+\.txt$/.test(file)) throw new Error(`Invalid license path: ${file}`);
  return read(join(root, "../licenses/texts", file));
}

function packageNotices(root: string, path: string, version: string, registry: Registry): Notice[] {
  const dir = join(root, path);
  const pkg = JSON.parse(read(join(dir, "package.json")));
  const name = path.split("node_modules/").at(-1);
  const id = `${name}@${version}`;
  if (pkg.version !== version || pkg.name !== name) throw new Error(`${id}: lock mismatch`);

  let text: string;
  let origin: string;
  const supplement = registry.supplements[id];
  if (supplement) {
    text = supplementalText(root, supplement.file);
    origin = `${supplement.source}\n${supplement.reason}`;
  } else if (name === "agent-base" || name === "https-proxy-agent") {
    const mit = read(join(dir, "README.md")).match(
      /\(The MIT License\).*?SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE\./s,
    );
    text = mit?.[0].replaceAll("&lt;", "<").replaceAll("&gt;", ">") ?? "";
    origin = "README.md (License)";
  } else {
    const files = readdirSync(dir).filter(f => /^(licen[cs]e|notice|copyright|copying)/i.test(f)).sort();
    text = files.map(f => read(join(dir, f))).join("\n");
    origin = files.join(", ");
  }
  if (registry.credits[id]) origin += "\n" + registry.credits[id];
  const result = [checked(id, path, text, registry.sha256[id], origin)];
  const part = registry.adaptations[id];
  if (part) {
    result.push(checked(`${id}/${part.id}`, path, supplementalText(root, part.file),
      registry.sha256[part.id], `${part.source}\n${part.reason}`));
  }
  const vendor = join(dir, "lib-vendor");
  if (existsSync(vendor)) {
    const names = readdirSync(vendor).sort();
    if (JSON.stringify(names) !== JSON.stringify(registry.embedded[id])) {
      throw new Error(`${id}: review embedded packages`);
    }
    for (const part of names) {
      const key = `${id}/${part}`;
      const file = `lib-vendor/${part}/LICENSE`;
      result.push(checked(key, path, read(join(dir, file)), registry.sha256[key], file));
    }
  } else if (registry.embedded[id]) {
    throw new Error(`${id}: missing embedded packages`);
  }
  return result;
}

// Include every runtime path, even if tree-shaken. Add the actual Rollup
// graph, generated helpers and CSS separately, regardless of lockfile flags.
export function collect(root: string, resources: Resources, dev = false) {
  const repo = resolve(root, "..");
  const project = checked("Elastic-2.0", "LICENSE", read(join(repo, "LICENSE")), projectHash, "LICENSE");
  const registry: Registry = JSON.parse(read(join(repo, "licenses/frontend.json")));
  const { components }: { components: Source[] } = JSON.parse(read(join(repo, "licenses/third-party.json")));
  const sources = components.filter(c => c.targets.includes("frontend"));
  const notices = sources.map(c => {
    if (!/^licenses\/texts\/[\w-]+\.txt$/.test(c.text)) throw new Error(`${c.id}: invalid text path`);
    return checked(c.id, c.text, read(join(repo, c.text)), c.sha256,
      `${c.name} · ${c.source} @ ${c.revision}\n${c.changes}\n${c.paths.join("\n")}`);
  });
  const packages: Record<string, LockEntry> = JSON.parse(read(join(root, "package-lock.json"))).packages;
  const extra = [...helpers, "tailwindcss"];
  if (dev) extra.push("react-refresh", "@vitejs/plugin-react");
  const needed = new Set([...extra.map(name => "node_modules/" + name), ...Object.values(resources).flat()]);
  for (const path of Object.keys(packages).sort()) {
    const entry = packages[path];
    if (!path || (entry.dev && !needed.has(path))) continue;
    if (!/^node_modules\/(?:[\w.@-]+\/)*[\w.-]+$/.test(path) || path.split("/").includes("..")) {
      throw new Error(`Invalid package path: ${path}`);
    }
    if (entry.optional && !needed.has(path) && !existsSync(join(root, path))) continue;
    notices.push(...packageNotices(root, path, entry.version, registry));
    needed.delete(path);
  }
  for (const id of requiredSources) {
    if (!sources.some(c => c.id === id)) throw new Error(`${id}: missing source notice`);
  }
  for (const id of ["quickselect", "valibot"]) {
    if (!notices.some(n => n.id.includes(`/${id}@`))) throw new Error(`${id}: missing embedded notice`);
  }
  if (needed.size) throw new Error(`No locked notice for ${[...needed].join(", ")}`);
  return { project, notices };
}

const page = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Licenses · OpenDRP</title>
  <style>
    :root { color-scheme: light dark; font: 1rem/1.6 system-ui, sans-serif }
    main { max-width: 38rem; margin: 8vh auto; padding: 1rem }
    h1 { line-height: 1.2; margin-top: .4rem }
    strong { color: light-dark(#166534, #86efac) }
    a { display: block; padding: .8rem 0; text-underline-offset: .2em }
  </style>
</head>
<body>
  <main>
    <strong>OpenDRP</strong>
    <h1>Licenses</h1>
    <p>Askar Dyussekeyev licenses the original OpenDRP web client and its original
    artwork under the Elastic License 2.0 (Elastic-2.0). Third-party code, styles
    and icons retain their own terms.</p>
    <a href="/licenses/LICENSE.txt">Elastic License 2.0 (plain text)</a>
    <a href="/licenses/THIRD_PARTY_NOTICES.txt">Third-party notices and licenses (plain text)</a>
    <p>Save both files to keep a copy offline.</p>
  </main>
</body>
</html>
`;

export function render({ project, notices }: ReturnType<typeof collect>): Record<string, string> {
  const intro = "OpenDRP web client — Third-party notices\n\n" +
    "The original OpenDRP portions are licensed by Askar Dyussekeyev under Elastic-2.0 (LICENSE.txt).\n" +
    "The following terms apply to their respective parts. This list includes runtime dependencies\n" +
    "and build helpers even when only some of their code is used. The client bundles and minifies code.\n";
  return {
    "index.html": page,
    "LICENSE.txt": project.text,
    [noticeFile]: intro + notices.map(n => `\n=== ${n.id} ===\n${n.origin}\n\n${n.text}\n`).join(""),
  };
}

export function verify(files: Record<string, string>, inventory: ReturnType<typeof collect>) {
  const expected = render(inventory);
  if (files["LICENSE.txt"] !== expected["LICENSE.txt"]) throw new Error("Elastic-2.0: invalid LICENSE.txt");
  if (files["index.html"] !== page) throw new Error("Invalid license page");
  if (files[noticeFile] !== expected[noticeFile]) {
    const missing = inventory.notices.find(n => !files[noticeFile]?.includes(`=== ${n.id} ===\n${n.origin}\n\n${n.text}\n`));
    throw new Error(`${missing?.id ?? noticeFile}: invalid third-party notices`);
  }
}

// Preserve nested node_modules paths. Stripping to the package name alone
// would merge different versions of react-is in this dependency tree.
export function modulePackage(id: string) {
  const normalized = id.replaceAll("\\", "/");
  const start = normalized.indexOf("/node_modules/");
  if (start === -1) return;
  const path = normalized.slice(start + 1).split("?")[0];
  const last = path.lastIndexOf("node_modules/") + "node_modules/".length;
  const name = path.slice(last).match(/^(?:@[^/]+\/)?[^/]+/)?.[0];
  if (!name) throw new Error("Unresolved dependency in client build");
  return path.slice(0, last) + name;
}

export function browserLicenses(): Plugin {
  let root: string;
  let inventory: ReturnType<typeof collect>;
  let credits: Record<string, string>;
  let resources: Resources;
  return {
    name: "opendrp-browser-licenses",
    enforce: "post",
    configResolved(config) {
      root = config.root;
      const registry: Registry = JSON.parse(read(join(root, "../licenses/frontend.json")));
      credits = Object.fromEntries(Object.entries(registry.credits).map(([id, credit]) =>
        ["node_modules/" + id.slice(0, id.lastIndexOf("@")), credit]));
    },
    configureServer(server) {
      const files = render(collect(root, {}, true));
      server.middlewares.use((req, res, next) => {
        const url = req.url?.split("?")[0] ?? "";
        if (url === "/licenses") return res.writeHead(308, { Location: "/licenses/" }).end();
        if (!url.startsWith("/licenses/")) return next();
        const name = url.slice("/licenses/".length) || "index.html";
        if (!Object.hasOwn(files, name)) return res.writeHead(404).end();
        res.setHeader("Content-Type", (name === "index.html" ? "text/html" : "text/plain") + "; charset=utf-8");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Cache-Control", "no-cache");
        res.end(files[name]);
      });
    },
    // Upstream copyright lines in ordinary comments can disappear before
    // esbuild sees them. Keep these credits in the corresponding JS chunks.
    renderChunk(code, chunk) {
      const lines = new Set(["OpenDRP licenses: /licenses/LICENSE.txt and /licenses/THIRD_PARTY_NOTICES.txt"]);
      for (const id of chunk.moduleIds) {
        const path = modulePackage(id);
        if (path && credits[path]) lines.add(credits[path]);
      }
      return { code: `/*! ${[...lines].join("\n * ")} */\n${code}`, map: null };
    },
    generateBundle(_, bundle) {
      resources = {};
      for (const item of Object.values(bundle)) {
        const paths = new Set<string>();
        if (item.type === "chunk") {
          if (!item.code.includes("/licenses/THIRD_PARTY_NOTICES.txt")) {
            throw new Error(`${item.fileName}: missing license banner`);
          }
          for (const name of helpers) paths.add("node_modules/" + name);
          for (const id of Object.keys(item.modules)) {
            const path = modulePackage(id);
            if (path) paths.add(path);
          }
        } else {
          if (item.fileName.endsWith(".css")) paths.add("node_modules/tailwindcss");
          for (const id of item.originalFileNames) {
            const path = modulePackage(resolve(root, id));
            if (path) paths.add(path);
          }
        }
        resources[item.fileName] = [...paths].sort();
      }
      inventory = collect(root, resources);
      for (const [name, source] of Object.entries(render(inventory))) {
        this.emitFile({ type: "asset", fileName: "licenses/" + name, source });
      }
    },
    writeBundle(options) {
      const dir = resolve(root, options.dir!, "licenses");
      const files = Object.fromEntries(readdirSync(dir).map(name => [name, read(join(dir, name))]));
      verify(files, inventory);
      // Local evidence only. No module paths or source maps in the web root.
      const cache = join(root, "node_modules/.cache");
      mkdirSync(cache, { recursive: true });
      const notices = inventory.notices.map(({ id, path, sha256 }) => ({ id, path, sha256 }));
      writeFileSync(join(cache, "opendrp-licenses.json"), JSON.stringify({ resources, notices }, null, 2));
    },
  };
}
