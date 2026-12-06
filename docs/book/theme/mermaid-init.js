// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL
//
// Turns ```mermaid code blocks into diagrams. Mermaid is loaded from a CDN at a
// pinned version only on pages that have a diagram.
(function () {
  const blocks = document.querySelectorAll("pre > code.language-mermaid");
  if (blocks.length === 0) return;
  blocks.forEach((code) => {
    const div = document.createElement("div");
    div.className = "mermaid";
    div.textContent = code.textContent;
    code.parentElement.replaceWith(div);
  });
  const dark = ["coal", "navy", "ayu"].some((t) => document.documentElement.classList.contains(t));
  import("https://cdn.jsdelivr.net/npm/mermaid@11.4.1/dist/mermaid.esm.min.mjs").then(({ default: mermaid }) => {
    mermaid.initialize({ startOnLoad: false, theme: dark ? "dark" : "default", securityLevel: "strict" });
    mermaid.run({ querySelector: ".mermaid" });
  });
})();
