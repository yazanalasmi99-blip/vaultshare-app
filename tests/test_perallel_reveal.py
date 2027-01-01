from concurrent.futures import ThreadPoolExecutor
import os
import pytest
import httpx

BASE_URL = os.getenv("VAULTSHARE_URL", "https://vaultshare-app.onrender.com").rstrip("/")


def _reveal_once(client: httpx.Client, token: str) -> int:
    res = client.post(f"{BASE_URL}/api/notes/{token}/reveal", timeout=30.0)
    return res.status_code


def test_parallel_reveal_allows_only_one_success():
    with httpx.Client() as client:
        create_res = client.post(
            f"{BASE_URL}/api/notes",
            json={"secret": "parallel-test-secret", "expires_in_minutes": 15},
            timeout=30.0,
        )
        assert create_res.status_code == 200
        token = create_res.json()["token"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(_reveal_once, client, token),
                pool.submit(_reveal_once, client, token),
            ]
            statuses = sorted(f.result() for f in futures)

        assert statuses == [200, 404], f"Unexpected statuses: {statuses}"
