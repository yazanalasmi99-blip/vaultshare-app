document.getElementById("btn").onclick = async () => {
  const res = await fetch("/api/reveal", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({token: location.hash.slice(1), passphrase: document.getElementById("pass").value})});
  const data = await res.json();
  document.getElementById("out").textContent = res.ok ? data.secret : data.detail;
};
