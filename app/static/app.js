const $ = id => document.getElementById(id);
let csrf = "";
async function api(url, body) {
  const res = await fetch(url, body && {method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf}, body: JSON.stringify(body)});
  const data = await res.json();
  $("msg").textContent = res.ok ? "" : (typeof data.detail === "string" ? data.detail : "Check your input");
  if (!res.ok) throw new Error();
  return data;
}
async function list() {
  $("notes").replaceChildren(...(await api("/api/notes")).map(n => {
    const li = document.createElement("li");
    li.textContent = `#${n.id} ${n.status} (expires ${new Date(n.expires_at).toLocaleString()}) `;
    if (n.status === "active") {
      const b = document.createElement("button");
      b.textContent = "Revoke";
      b.onclick = async () => { await api(`/api/notes/${n.id}/revoke`, {}); list(); };
      li.append(b);
    }
    return li;
  }));
}
for (const action of ["login", "register"]) $(action).onclick = async () => {
  csrf = (await api(`/api/auth/${action}`, {email: $("email").value, password: $("password").value})).csrf;
  $("auth").hidden = true; $("app").hidden = false; list();
};
$("secret").onchange = async () => { if ($("secret").value) $("advice").textContent = (await api("/api/classify", {text: $("secret").value})).advisory; };
$("create").onclick = async () => {
  const r = await api("/api/notes", {secret: $("secret").value, expires_in_minutes: Number($("minutes").value), passphrase: $("passphrase").value});
  $("link").textContent = location.origin + r.link;
  $("secret").value = $("passphrase").value = "";
  list();
};
