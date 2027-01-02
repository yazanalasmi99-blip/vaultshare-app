from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient
from app.main import app


def test_flow():
    c = TestClient(app, base_url="https://test")
    email = f"t{__import__('time').time()}@x.com"
    csrf = c.post("/api/auth/register", json={"email": email, "password": "password123"}).json()["csrf"]
    assert c.post("/api/notes", json={"secret": "s"}).status_code == 403  # no CSRF token
    head = {"X-CSRF-Token": csrf}
    token = c.post("/api/notes", json={"secret": "hello", "passphrase": "pp"}, headers=head).json()["link"].split("#")[1]
    assert c.post("/api/reveal", json={"token": token, "passphrase": "no"}).status_code == 403
    with ThreadPoolExecutor(2) as pool:
        codes = sorted(pool.map(lambda _: c.post("/api/reveal", json={"token": token, "passphrase": "pp"}).status_code, range(2)))
    assert codes == [200, 404]
    assert c.get("/api/notes").json()[0]["status"] == "read"
