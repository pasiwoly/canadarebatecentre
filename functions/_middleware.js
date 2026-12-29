// Injects secure form wiring into existing pages without altering their copy,
// terms, consent placement, or Google Places address autocomplete.
// Also strips Netlify Forms attributes (site is on Cloudflare Pages; submissions
// go to /api/* instead) and adds basic security headers.
export async function onRequest(context) {
  const response = await context.next();
  const url = new URL(context.request.url);
  const path = url.pathname.replace(/\.html$/, "");
  const type = response.headers.get("content-type") || "";
  if (!type.includes("text/html")) return response;
  const wire = ["/", "/index", "/apply", "/approved", "/contractor"].includes(path);
  let out = new HTMLRewriter()
    .on("form", { element(el) { el.removeAttribute("data-netlify"); el.removeAttribute("netlify"); el.removeAttribute("data-netlify-honeypot"); } })
    .on("body", { element(el) { if (wire) el.append('<script src="/app.js" defer></script>', { html: true }); } })
    .transform(response);
  const headers = new Headers(out.headers);
  headers.set("x-content-type-options", "nosniff");
  headers.set("referrer-policy", "strict-origin-when-cross-origin");
  headers.set("x-frame-options", "SAMEORIGIN");
  if (path === "/admin") headers.set("cache-control", "no-store");
  return new Response(out.body, { status: out.status, statusText: out.statusText, headers });
}
