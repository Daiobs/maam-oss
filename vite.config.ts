import { defineConfig, type Plugin } from "vite";

const host = process.env.TAURI_DEV_HOST;

function hotDistLoaderPlugin(): Plugin {
  return {
    name: "maam-hotdist-loader",
    apply: "build",
    transformIndexHtml: {
      order: "post",
      handler(html) {
        const scriptRe = /<script\s+type="module"\s+crossorigin\s+src="(\.?\/assets\/[^"]+\.m?js)"><\/script>/i;
        const scriptMatch = html.match(scriptRe);
        if (!scriptMatch) return html;
        const entryJs = scriptMatch[1].replace(/^\.\//, "/");
        const cssRe = /<link\s+rel="stylesheet"\s+crossorigin\s+href="(\.?\/assets\/[^"]+\.css)">/gi;
        const entryCss: string[] = [];
        let m: RegExpExecArray | null;
        while ((m = cssRe.exec(html)) !== null) {
          entryCss.push(m[1].replace(/^\.\//, "/"));
        }
        let next = html.replace(scriptRe, "").replace(cssRe, "");
        const loader = `<script>
(function(){
  var builtinJs = ${JSON.stringify(entryJs)};
  var builtinCss = ${JSON.stringify(entryCss)};
  var loadedFallback = false;
  function appendCss(base, list, isHot){
    for (var i = 0; i < list.length; i++){
      var l = document.createElement("link");
      l.rel = "stylesheet";
      if (isHot) { l.crossOrigin = "anonymous"; l.setAttribute("data-hot-css", "1"); }
      l.href = base + list[i];
      document.head.appendChild(l);
    }
  }
  function loadBuiltin(){
    if (loadedFallback) return;
    loadedFallback = true;
    var oldCss = document.querySelectorAll('link[data-hot-css="1"]');
    for (var i = 0; i < oldCss.length; i++) {
      if (oldCss[i].parentNode) oldCss[i].parentNode.removeChild(oldCss[i]);
    }
    appendCss("", builtinCss, false);
    var s = document.createElement("script");
    s.type = "module";
    s.crossOrigin = "anonymous";
    s.src = builtinJs;
    document.head.appendChild(s);
  }
  var isTauri = location.protocol === "tauri:" || location.hostname === "tauri.localhost";
  if (!isTauri) { loadBuiltin(); return; }
  var hotBase = location.protocol === "tauri:" ? "hotdist://localhost" : (location.protocol + "//hotdist.localhost");
  function rollbackAndFallback(){
    if (window.__maamAppMounted) return;
    try { fetch(hotBase + "/__rollback__", { cache: "no-store" }).catch(function(){}); } catch (_) {}
    loadBuiltin();
  }
  fetch(hotBase + "/__boot__.json", { cache: "no-store" }).then(function(r){
    if (r.status !== 200) throw new Error("none");
    return r.json();
  }).then(function(m){
    if (!m || !m.entryJs || !Array.isArray(m.entryCss)) throw new Error("bad");
    window.__maamHotBundleVersion = m.bundleVersion || "";
    appendCss(hotBase, m.entryCss, true);
    var s = document.createElement("script");
    s.type = "module";
    s.crossOrigin = "anonymous";
    s.src = hotBase + m.entryJs;
    s.onerror = rollbackAndFallback;
    document.head.appendChild(s);
    window.setTimeout(function(){ if (!window.__maamAppMounted) rollbackAndFallback(); }, 8000);
  }).catch(loadBuiltin);
})();
</script>`;
        next = next.replace("</head>", `${loader}\n  </head>`);
        return next;
      },
    },
  };
}

export default defineConfig({
  base: "./",
  clearScreen: false,
  plugins: [hotDistLoaderPlugin()],
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host
      ? {
          protocol: "ws",
          host,
          port: 1421,
        }
      : undefined,
    watch: {
      ignored: ["**/src-tauri/**"],
    },
  },
});
