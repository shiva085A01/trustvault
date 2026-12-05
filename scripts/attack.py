"""Live red-team verification script for TrustVault (run against local OR own deployed URL).

Usage:
    python scripts/attack.py http://127.0.0.1:8000
    python scripts/attack.py https://your-own-trustvault.onrender.com
"""

import re
import sys
import uuid

import httpx

_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]*)"')
_DOC_ID_RE = re.compile(
    r"/documents/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/delete"
)


def _extract_csrf(html: str) -> str:
    match = _CSRF_RE.search(html)
    if not match:
        raise RuntimeError("Missing csrf_token in HTML response.")
    return match.group(1)


def _signup(client: httpx.Client, email: str, password: str) -> None:
    page = client.get("/signup")
    page.raise_for_status()
    csrf = _extract_csrf(page.text)
    resp = client.post(
        "/signup",
        data={"csrf_token": csrf, "email": email, "password": password},
    )
    if resp.status_code != 303:
        raise RuntimeError(f"Signup failed for {email}: HTTP {resp.status_code}")


def _upload_sample(client: httpx.Client, title: str) -> uuid.UUID:
    dash = client.get("/documents")
    dash.raise_for_status()
    csrf = _extract_csrf(dash.text)
    resp = client.post(
        "/documents/upload",
        data={"csrf_token": csrf, "title": title},
        files={"file": ("secret.txt", b"confidential red-team payload", "text/plain")},
    )
    if resp.status_code != 303:
        raise RuntimeError(f"Upload failed: HTTP {resp.status_code}")
    dash2 = client.get("/documents")
    ids = _DOC_ID_RE.findall(dash2.text)
    if not ids:
        raise RuntimeError("Could not find uploaded document ID.")
    return uuid.UUID(ids[0])


def run_attack(base_url: str) -> int:
    run_id = uuid.uuid4().hex[:8]
    victim_email = f"victim_{run_id}@example.com"
    attacker_email = f"attacker_{run_id}@example.com"
    password = f"RedTeam-StrongPass-{run_id}"

    results: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        results.append((name, ok, detail))
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}: {detail}")

    with (
        httpx.Client(base_url=base_url, follow_redirects=False, timeout=20.0) as anon,
        httpx.Client(base_url=base_url, follow_redirects=False, timeout=20.0) as victim,
        httpx.Client(base_url=base_url, follow_redirects=False, timeout=20.0) as attacker,
    ):
        health = anon.get("/healthz")
        record(
            "Health check + DB",
            health.status_code == 200 and health.json().get("db") == "ok",
            f"HTTP {health.status_code} {health.text}",
        )

        _signup(victim, victim_email, password)
        _signup(attacker, attacker_email, password)
        victim_doc = _upload_sample(victim, f"Victim Doc {run_id}")
        attacker_doc = _upload_sample(attacker, f"Attacker Doc {run_id}")

        # 1. Anonymous forced browsing
        r_anon = anon.get(f"/documents/{victim_doc}/download")
        record("Anonymous forced browsing", r_anon.status_code == 401, f"HTTP {r_anon.status_code}")

        # 2. Tampered cookie
        tampered = httpx.Client(base_url=base_url, follow_redirects=False, timeout=20.0)
        tampered.cookies.set("tv_session", "forged-session-token-value")
        r_cookie = tampered.get("/documents")
        tampered.close()
        record(
            "Tampered session cookie", r_cookie.status_code == 401, f"HTTP {r_cookie.status_code}"
        )

        # 3. IDOR & ID guessing return identical 404
        r_idor = attacker.get(f"/documents/{victim_doc}/download")
        r_guess = attacker.get(f"/documents/{uuid.uuid4()}/download")
        record(
            "IDOR & UUID guessing uniform 404",
            r_idor.status_code == 404 and r_guess.status_code == 404,
            f"idor={r_idor.status_code}, guess={r_guess.status_code}",
        )

        # 4. Missing CSRF rejected
        r_csrf = attacker.post(f"/documents/{attacker_doc}/delete", data={})
        record("Missing CSRF rejected", r_csrf.status_code == 403, f"HTTP {r_csrf.status_code}")

        # 5. View-only share cannot download or manage (G3/G4)
        v_dash = victim.get("/documents")
        v_csrf = _extract_csrf(v_dash.text)
        s_resp = victim.post(
            f"/documents/{victim_doc}/share",
            data={"csrf_token": v_csrf, "email": attacker_email, "level": "view"},
        )
        v_dash2 = victim.get("/documents")
        share_match = re.search(rf"/documents/{victim_doc}/revoke/([0-9a-f\-]{{36}})", v_dash2.text)
        if s_resp.status_code != 303 or not share_match:
            record("Share grant setup", False, f"HTTP {s_resp.status_code}")
            return 1
        share_id = share_match.group(1)

        r_view = attacker.get(f"/documents/{victim_doc}")
        r_dl = attacker.get(f"/documents/{victim_doc}/download")
        a_csrf = _extract_csrf(attacker.get("/documents").text)
        r_del = attacker.post(f"/documents/{victim_doc}/delete", data={"csrf_token": a_csrf})
        record(
            "View-only blocks download & delete",
            r_view.status_code == 200 and r_dl.status_code == 403 and r_del.status_code == 403,
            f"view={r_view.status_code}, download={r_dl.status_code}, delete={r_del.status_code}",
        )

        # 6. Immediate revocation (G2)
        v_csrf2 = _extract_csrf(victim.get("/documents").text)
        rev_resp = victim.post(
            f"/documents/{victim_doc}/revoke/{share_id}",
            data={"csrf_token": v_csrf2},
        )
        r_post_rev_view = attacker.get(f"/documents/{victim_doc}")
        r_post_rev_dl = attacker.get(f"/documents/{victim_doc}/download")
        record(
            "Immediate revoke kills old link/id",
            rev_resp.status_code == 303
            and r_post_rev_view.status_code == 404
            and r_post_rev_dl.status_code == 404,
            f"revoke={rev_resp.status_code}, post_view={r_post_rev_view.status_code}, "
            f"post_dl={r_post_rev_dl.status_code}",
        )

        # 7. Body parameter tampering rejected (G4)
        a_csrf2 = _extract_csrf(attacker.get("/documents").text)
        r_body = attacker.post(
            f"/documents/{attacker_doc}/share",
            data={
                "csrf_token": a_csrf2,
                "email": victim_email,
                "level": "download",
                "document_id": str(victim_doc),
            },
        )
        record(
            "Body document_id tampering rejected",
            r_body.status_code == 400,
            f"HTTP {r_body.status_code}",
        )

        # 8. Audit chain verifies (G5)
        verify = victim.get("/audit/verify")
        record(
            "Audit hash chain verified",
            verify.status_code == 200 and verify.json().get("valid") is True,
            f"HTTP {verify.status_code} {verify.text}",
        )

    failures = [name for name, ok, _ in results if not ok]
    print(f"\nSummary: {len(results) - len(failures)}/{len(results)} checks passed.")
    return 1 if failures else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scripts/attack.py <base_url>", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(run_attack(sys.argv[1].rstrip("/")))
