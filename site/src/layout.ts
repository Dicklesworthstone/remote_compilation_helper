import { latest } from "./facts";
import { icon } from "./parts";

export const origin = "https://rch-tool.com";
/** Where this build is served. Link previews are fetched from here; the canonical address is always `origin`. */
export const host = process.env.SITE_ORIGIN?.replace(/\/$/, "") || origin;
export const repo = "https://github.com/Dicklesworthstone/remote_compilation_helper";
export const blob = (path: string) => `${repo}/blob/main/${path}`;
export const install = `curl -fsSL "https://raw.githubusercontent.com/Dicklesworthstone/remote_compilation_helper/main/install.sh?$(date +%s)" | bash -s -- --easy-mode`;

export const escape = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/**
 * The mark: a terminal on the left, three workers on the right, and the dashed routes between them.
 * site.js runs the dashes outward as the page scrolls; without scripts the routes stand still.
 */
export const mark = `<svg class="mark" viewBox="0 0 40 30" aria-hidden="true"><rect class="box" x="1.5" y="7" width="17" height="15" rx="3.6"/><path class="prompt" d="m5.6 11.6 3.1 2.9-3.1 2.9M10.6 17.6h4"/><path class="route" d="M18.5 14.5c6 0 7-9 13-9M18.5 14.5h13M18.5 14.5c6 0 7 9 13 9"/><rect class="node" x="31.5" y="3" width="6.5" height="5" rx="1.6"/><rect class="node" x="31.5" y="12" width="6.5" height="5" rx="1.6"/><rect class="node" x="31.5" y="21" width="6.5" height="5" rx="1.6"/></svg>`;

export interface Shell {
  title: string;
  path: string;
  body: string;
  description?: string;
  /** The middle of the header: the chapters of the home page, or the site's sections. */
  nav?: string;
  head?: string;
  solid?: boolean;
  /** The page's share card, with its content hash, and what it shows. */
  share: { src: string; wide?: string; alt: string };
  version: (file: string) => string;
}

const sections = [
  ["/", "Overview"],
  ["/docs/", "Docs"],
  ["/#install", "Install"],
] as const;
/** The site's sections. In the home page's menu, its chapter list already covers Install. */
const site = (path: string, inMenuWithChapters = false) =>
  sections
    .filter(([to]) => !(inMenuWithChapters && to === "/#install"))
    .map(
      ([to, label]) =>
        `<a href="${to}"${path === to || (to === "/docs/" && path.startsWith("/docs/")) ? ' aria-current="page"' : ""}><span class="dot" aria-hidden="true"></span>${label}</a>`,
    )
    .join("");

export const description =
  "RCH moves your coding agents’ builds off your machine. A Claude Code hook sends cargo, gcc, make and go builds and bun tests to your own Linux servers over SSH, streams the output back live and copies the build outputs home, with no change to your build files.";

export function shell(o: Shell) {
  const desc = o.description ?? description;
  const full = o.path === "/" ? o.title : `${o.title} · RCH`;
  const release = `v${latest.version}`;
  // The not-found page is served at whatever address was missing; it has no address of its own to claim.
  const missing = o.path === "/404/";
  // Both faces are preloaded: every page's first screen sets text in each (the header's search key and the eyebrows
  // are mono), and a face found only by the first layout can arrive after the first paint and move the text.
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"><meta name="theme-color" content="#05070d"><title>${escape(full)}</title><meta name="description" content="${escape(desc)}">${missing ? '<meta name="robots" content="noindex">' : `<link rel="canonical" href="${origin + o.path}">`}<meta property="og:type" content="website"><meta property="og:site_name" content="RCH · Remote Compilation Helper"><meta property="og:title" content="${escape(full)}"><meta property="og:description" content="${escape(desc)}">${missing ? "" : `<meta property="og:url" content="${host + o.path}">`}<meta property="og:image" content="${host + o.share.src}"><meta property="og:image:type" content="image/jpeg"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="${escape(o.share.alt)}"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${escape(full)}"><meta name="twitter:description" content="${escape(desc)}"><meta name="twitter:image" content="${host + (o.share.wide ?? o.share.src)}"><meta name="twitter:image:alt" content="${escape(o.share.alt)}"><link rel="icon" href="/icon.svg" type="image/svg+xml"><link rel="preload" href="/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin><link rel="preload" href="/fonts/mono-latin.woff2" as="font" type="font/woff2" crossorigin><link rel="stylesheet" href="${o.version("/site.css")}">${o.head ?? ""}<script type="module" src="${o.version("/site.js")}"></script></head>
<body class="${o.solid ? "solid" : ""}"><a class="skip" href="#main">Skip to content</a><header class="top"><div class="bar"><a href="/" class="brand" aria-label="RCH home">${mark}<span>RCH</span></a><nav class="chapters" aria-label="${o.nav ? "Chapters" : "Site"}">${o.nav ?? site(o.path)}</nav><div class="tools"><a class="find" href="/docs/" data-palette aria-label="Search the docs">${icon("search")}<span>Search</span><kbd>/</kbd></a><a class="btn go sm" href="${repo}">GitHub${icon("out")}</a><details class="menu"><summary aria-label="Menu">${icon("menu")}</summary><nav aria-label="Menu">${o.nav ? `${o.nav}<hr>` : ""}${site(o.path, !!o.nav)}<a class="btn go" href="${repo}">GitHub${icon("out")}</a></nav></details></div></div><span class="progress" aria-hidden="true"><i></i></span></header>
<main id="main">${o.body}</main><footer class="end"><div class="wrap"><div class="end-top"><div class="end-brand"><a href="/" class="brand">${mark}<span>RCH</span></a><p>Remote Compilation Helper moves your coding agents’ builds onto your own Linux servers, and brings the results home.</p><p class="end-ver"><a href="${repo}/releases/latest">${release}</a>${latest.date ? `<span>${latest.date}</span>` : ""}</p></div><nav class="end-cols" aria-label="Footer"><div><p class="micro">Start</p><a href="/#install">Install</a><a href="/docs/quickstart/">Quick start</a><a href="/docs/workers/">Set up workers</a><a href="/docs/ssh/">SSH keys</a></div><div><p class="micro">Run it</p><a href="/docs/config/">Configuration</a><a href="/docs/troubleshooting/">Troubleshooting</a><a href="/docs/rabs/">RABS</a><a href="/docs/reference/">Full reference</a></div><div><p class="micro">Project</p><a href="${repo}">GitHub</a><a href="${repo}/issues">Issues</a><a href="${repo}/releases">Releases</a><a href="${blob("LICENSE")}">License</a></div></nav></div><p class="end-note">Rust · macOS and Linux · <a href="${blob("LICENSE")}">MIT with an OpenAI/Anthropic rider</a></p></div></footer></body></html>`;
}
