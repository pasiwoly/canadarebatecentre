// Canada Rebate Centre live form wiring. Address autocomplete is left untouched.
(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => [...(r || document).querySelectorAll(s)];
  const val = (el) => el ? String(el.value || "").trim() : "";
  function byIds(ids) { for (const id of ids) { const el = document.getElementById(id); if (el) return el; } return null; }
  function labelText(el) {
    let t = "";
    if (el.id) { const l = document.querySelector('label[for="' + el.id + '"]'); if (l) t += l.textContent; }
    const wrap = el.closest("label"); if (wrap) t += " " + wrap.textContent;
    const field = el.closest(".field,div"); if (field) { const l = field.querySelector("label"); if (l) t += " " + l.textContent; }
    const prev = el.previousElementSibling; if (prev) t += " " + prev.textContent; const parentPrev = el.parentElement && el.parentElement.previousElementSibling; if (parentPrev) t += " " + parentPrev.textContent; return (t + " " + (el.placeholder || "") + " " + (el.name || "") + " " + (el.id || "")).toLowerCase().replace(/[-_]+/g, " ");
  }
  function findField(ids, patterns, types) {
    const root = findField.root || document; const direct = byIds(ids); if (direct && val(direct) && (root === document || root.contains(direct))) return direct;
    const matches = $$("input,textarea,select", root === document ? null : root).filter(el => (!types || types.includes(el.type)) && patterns.some(p => p.test(labelText(el)))); for (const p of patterns) { const f = matches.find(el => val(el) && p.test(labelText(el))); if (f) return f; } if (root !== document) { const all = $$("input,textarea,select").filter(el => (!types || types.includes(el.type)) && patterns.some(p => p.test(labelText(el)))); const f2 = all.find(el => val(el)); if (f2) return f2; } return matches[0] || null;
  }
  function statusBox(anchor) {
    let box = $("#crc-status");
    if (!box) { box = document.createElement("div"); box.id = "crc-status"; box.setAttribute("role", "status"); box.style.cssText = "margin:16px 0;padding:14px;border-radius:10px;font-size:15px;line-height:1.5;display:none"; if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(box, anchor.nextSibling); else document.body.appendChild(box); }
    return box;
  }
  function show(anchor, msg, ok) { const b = statusBox(anchor); b.style.display = "block"; b.style.background = ok ? "#e6f6ec" : "#fdecec"; b.style.color = ok ? "#14532d" : "#7f1d1d"; b.innerHTML = msg; b.scrollIntoView({ behavior: "smooth", block: "center" }); return b; }
  async function post(path, data) {
    const r = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(Object.assign({ website: "" }, data)) });
    let out = {}; try { out = await r.json(); } catch (e) {}
    if (!r.ok || out.ok === false) throw new Error(out.error || "Submission failed. Please try again.");
    return out;
  }
  // Remove raw card / bank collection wherever it appears; keep authorization checkboxes.
  function removeSensitiveFields() {
    const bad = /card number|expiry|cvc|cvv|transit|institution|account number|bank account number|routing/;
    $$("input").forEach(el => { if (el.type !== "checkbox" && bad.test(labelText(el))) { const f = el.closest(".field") || el.parentElement; if (f) f.remove(); else el.remove(); } });
    $$("h2,h3,h4,p,legend").forEach(el => { if (/^(credit card|bank account( \(pad\))?)$/i.test(el.textContent.trim())) el.remove(); });
  }
  function fixBranding() { $$("footer,footer *").forEach(el => { if (el.children.length === 0 && /RebateBridge/.test(el.textContent)) el.textContent = el.textContent.replace(/RebateBridge/g, "Canada Rebate Centre"); }); }
  function checkboxes() { const root = findField.root || document; return $$('input[type="checkbox"]', root === document ? null : root); }
  function boxBy(pattern, fallbackIndex) { return checkboxes().find(el => pattern.test(labelText(el))) || checkboxes()[fallbackIndex] || null; }
  async function submitApply(btn) { findField.root = btn.closest("form,section") || document;
    const nameEl = findField(["name", "fullName", "full_name", "clientName", "hName"], [/full.*name/, /legal name/, /name/]);
    const emailEl = findField(["email", "hEmail"], [/email/], ["email", "text"]);
    const phoneEl = findField(["phone", "hPhone"], [/phone/]);
    const dobEl = findField(["dob", "dateOfBirth", "date_of_birth"], [/date of birth/, /dob/]);
    const addrEl = findField(["addr", "address", "homeAddress", "home_address"], [/home address/, /address/]);
    const amtEl = findField(["amount", "rebateAmount", "rebate_amount", "amt"], [/borrowing/, /rebate amount/, /amount/], ["number", "text", ""]);
    const credit = boxBy(/credit/, 0), terms = boxBy(/terms|agree/, 1);
    const data = { name: val(nameEl), email: val(emailEl), phone: val(phoneEl), date_of_birth: val(dobEl), address: val(addrEl), rebate_amount: val(amtEl), credit_consent: !!(credit && credit.checked), terms_consent: !!(terms && terms.checked), job_token: new URLSearchParams(location.search).get("job") || "" };
    if (!data.name || !data.email || !data.phone || !data.address || !data.rebate_amount) return show(btn, "Please complete all required fields before continuing.", false);
    if (!data.credit_consent || !data.terms_consent) return show(btn, "Please check both consent boxes before continuing.", false);
    btn.disabled = true; const old = btn.textContent; btn.textContent = "Submitting...";
    try {
      const out = await post("/api/apply", data);
      sessionStorage.setItem("crc_application", JSON.stringify({ id: out.id, name: data.name, email: data.email, amount: data.rebate_amount }));
      location.href = "/approved";
    } catch (e) { btn.disabled = false; btn.textContent = old; show(btn, "We could not submit your application: " + e.message + " Please check your details and try again.", false); }
  }
  async function submitContractor(btn) {
    findField.root = btn.closest("form,section") || document;
    const get = (ids, pats) => val(findField(ids, pats));
    const data = {
      contractor_name: get(["cName", "contractorName", "contractor_name"], [/contractor.*name/, /your name/]),
      business_name: get(["cBiz", "businessName", "business_name", "company"], [/business/, /company/]),
      contractor_email: get(["cEmail", "contractorEmail", "contractor_email"], [/contractor.*email/, /your email/]),
      contractor_phone: get(["cPhone", "contractorPhone"], [/contractor.*phone/]),
      client_name: get(["clName", "clientName", "client_name"], [/client.*name/, /homeowner.*name/, /client/]),
      client_email: get(["clEmail", "clientEmail"], [/client.*email/]),
      client_phone: get(["clPhone", "clientPhone"], [/client.*phone/]),
      job_address: get(["jobAddr", "jobAddress", "job_address"], [/job address/, /property address/, /address/]),
      amount: get(["jobAmt", "jobAmount", "amount"], [/borrowing/, /rebate amount/, /amount/]),
      work_description: get(["jobDesc", "workDescription", "description"], [/work/, /description/]),
      terms_consent: true
    };
    if (!data.contractor_name) data.contractor_name = data.business_name; if (!data.client_name) data.client_name = data.business_name; if (!data.client_phone) data.client_phone = get(["phone"], [/phone/]); if (!data.client_name || !data.job_address || !data.amount) return show(btn, "Please complete client name, job address, and amount.", false);
    btn.disabled = true; const old = btn.textContent; btn.textContent = "Creating link...";
    try {
      const out = await post("/api/contractor", data);
      const box = show(btn, "<strong>Client link ready.</strong> Owner notified: " + String(out.notified) + "<br>Send this link to your client:<br><a href=\"" + out.link + "\">" + out.link + "</a><br><button type=\"button\" id=\"crc-copy\" style=\"margin-top:10px;padding:10px 16px;border:0;border-radius:8px;background:#14532d;color:#fff;cursor:pointer\">Copy link</button>", true);
      const copy = $("#crc-copy", box);
      if (copy) copy.addEventListener("click", async () => { try { await navigator.clipboard.writeText(out.link); copy.textContent = "Copied!"; } catch (e) { copy.textContent = out.link; } });
    } catch (e) { show(btn, "We could not create the client link: " + e.message, false); }
    btn.disabled = false; btn.textContent = old;
  }
  function approvedIdentity(btn) {
    let saved = {}; try { saved = JSON.parse(sessionStorage.getItem("crc_application") || "{}"); } catch (e) {}
    let nameEl = byIds(["crc-name", "name", "fullName"]), emailEl = byIds(["crc-email", "email"]);
    if (!nameEl || !emailEl) {
      const wrap = document.createElement("div");
      wrap.innerHTML = '<div class="field"><label for="crc-name">Full name</label><input id="crc-name" autocomplete="name" required></div><div class="field"><label for="crc-email">Email</label><input id="crc-email" type="email" autocomplete="email" required></div><p style="margin:12px 0;line-height:1.5">No card or bank details are collected on this page. A secure payment-processor link will be sent to you to complete bank/card setup.</p>';
      btn.parentNode.insertBefore(wrap, btn);
      nameEl = $("#crc-name"); emailEl = $("#crc-email");
    }
    if (saved.name && !nameEl.value) nameEl.value = saved.name;
    if (saved.email && !emailEl.value) emailEl.value = saved.email;
    return { nameEl, emailEl, saved };
  }
  async function submitPayment(btn) {
    const idn = approvedIdentity(btn);
    const charge = boxBy(/charge|60-day|grace/, 0), pad = boxBy(/pad|pre-authorized|preauthorized/, 1);
    const data = { name: val(idn.nameEl), email: val(idn.emailEl), amount: idn.saved.amount || "", application_id: idn.saved.id || "", charge_authorization: !!(charge && charge.checked), pad_authorization: !!(pad && pad.checked) };
    if (!data.name || !data.email) return show(btn, "Please enter your name and email.", false);
    if (!data.charge_authorization || !data.pad_authorization) return show(btn, "Please check both authorization boxes.", false);
    btn.disabled = true; const old = btn.textContent; btn.textContent = "Recording authorization...";
    try {
      await post("/api/payment-authorization", data);
      show(btn, "<strong>Authorization recorded.</strong> Thank you. A secure payment-processor link will be sent to " + data.email + " to complete bank/card setup. No card or bank details were collected on this page.", true);
      btn.textContent = "Authorization recorded";
    } catch (e) { btn.disabled = false; btn.textContent = old; show(btn, "We could not record your authorization: " + e.message, false); }
  }
  async function prefillJob() {
    const t = new URLSearchParams(location.search).get("job");
    if (!t) return;
    try {
      const r = await fetch("/api/job/" + encodeURIComponent(t)); const out = await r.json();
      if (!out.ok) return;
      const j = out.job;
      const set = (ids, pats, v) => { const el = findField(ids, pats); if (el && v) { el.value = v; el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true })); } };
      set(["name", "fullName", "clientName"], [/full.*name/, /legal name/, /name/], j.client_name);
      set(["email"], [/email/], j.client_email);
      set(["phone"], [/phone/], j.client_phone);
      set(["addr", "address", "homeAddress"], [/home address/, /address/], j.job_address);
      set(["amount", "rebateAmount", "amt"], [/borrowing/, /rebate amount/, /amount/], j.amount);
    } catch (e) {}
  }
  function init() {
    removeSensitiveFields(); fixBranding();
    const path = location.pathname.replace(/\.html$/, "");
    if (path === "/approved" || $("#approved")) { const b = $$("button").find(x => /authorize/i.test(x.textContent)); if (b && path === "/approved") approvedIdentity(b); }
    prefillJob();
    document.addEventListener("submit", (e) => { e.preventDefault(); }, true);
    document.addEventListener("click", (e) => {
      const btn = e.target.closest("button,a,input[type=submit]");
      if (!btn || btn.id === "crc-copy") return;
      const text = (btn.textContent || btn.value || "").trim();
      const isContractor = /generate.*(link|text)|create.*link|start a job/i.test(text) && !/contractor/i.test(btn.getAttribute("href") || "");
      const isPayment = /authorize/i.test(text);
      const isApply = /^continue/i.test(text) || /submit application/i.test(text);
      if (!isContractor && !isPayment && !isApply) return;
      if (btn.tagName === "A" && btn.getAttribute("href") && !isApply && !isPayment && !isContractor) return;
      e.preventDefault(); e.stopPropagation();
      if (isContractor) submitContractor(btn);
      else if (isPayment) submitPayment(btn);
      else submitApply(btn);
    }, true);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
