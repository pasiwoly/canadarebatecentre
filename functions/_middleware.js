// Injects secure form wiring into existing pages without altering their copy,
// terms, consent placement, or Google Places address autocomplete.
// Strips Netlify Forms attributes (Cloudflare Pages; submissions go to /api/*).
// Gates /admin behind Cloudflare Access identity (owner only). Until Access is
// activated, /admin returns 401 to everyone rather than being public.
export async function onRequest(context) {
  const url = new URL(context.request.url);
  const path = url.pathname.replace(/\.html$/, "");
  if (path === "/admin") {
    const email = (context.request.headers.get("cf-access-authenticated-user-email") || "").toLowerCase();
    if (email !== "pasi@kestandyork.com") {
      return new Response("<!doctype html><title>Admin — Canada Rebate Centre</title><main style='font-family:system-ui;padding:40px'><h1>Admin sign-in required</h1><p>This page is protected. Sign in with pasi@kestandyork.com through Cloudflare Access (email one-time PIN) to view applications.</p></main>", { status: 401, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" } });
    }
  }
  const response = await context.next();
  const type = response.headers.get("content-type") || "";
  if (path === "/app.js") { const h = new Headers(response.headers); h.set("cache-control", "no-cache"); return new Response(response.body, { status: response.status, headers: h }); } if (!type.includes("text/html")) return response;
  const wire = ["/", "/index", "/apply", "/approved", "/contractor"].includes(path);
  let out = new HTMLRewriter()
    .on("form", { element(el) { el.removeAttribute("data-netlify"); el.removeAttribute("netlify"); el.removeAttribute("data-netlify-honeypot"); } })
    .on("body", { element(el) { if (wire) el.append('<script src="/app.js?v=20261229e" defer></script>', { html: true }); } })
    .transform(response);
  const headers = new Headers(out.headers);
  headers.set("x-content-type-options", "nosniff");
  headers.set("referrer-policy", "strict-origin-when-cross-origin");
  headers.set("x-frame-options", "SAMEORIGIN");
  if (path === "/admin") headers.set("cache-control", "no-store");
  return new Response(out.body, { status: out.status, statusText: out.statusText, headers });
}
