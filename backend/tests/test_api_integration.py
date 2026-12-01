from fastapi.testclient import TestClient

from app.main import app

EICAR_STR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def test_health_and_dashboard_empty(isolated_env):
    with TestClient(app) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ONLINE"
        assert r.json()["yara_rules_loaded"] >= 5

        d = client.get("/api/dashboard")
        assert d.status_code == 200
        assert d.json()["total_scans"] == 0


def test_upload_clean_and_eicar_and_reports(isolated_env):
    with TestClient(app) as client:
        # Clean TXT file
        r1 = client.post("/api/scans/upload", files={"file": ("hello.txt", b"Hello PIXELGUARD world.\n", "text/plain")})
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["classification"] == "CLEAN"
        assert d1["detected_type"] == "TXT"

        # EICAR test file
        r2 = client.post("/api/scans/upload", files={"file": ("eicar.txt", EICAR_STR, "text/plain")})
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["classification"] == "MALICIOUS"
        assert d2["threat_score"] >= 90
        assert any(m["rule_name"] == "EICAR_Test_File" for m in d2["yara_matches"])

        # History & filtering
        hist = client.get("/api/scans?classification=MALICIOUS")
        assert hist.status_code == 200
        assert len(hist.json()) == 1
        assert hist.json()[0]["scan_id"] == d2["scan_id"]

        hist_search = client.get("/api/scans?search=HELLO")
        assert hist_search.status_code == 200
        assert len(hist_search.json()) == 1
        assert hist_search.json()[0]["filename"] == "hello.txt"

        hist_sev = client.get("/api/scans?sort_by=severity")
        assert hist_sev.status_code == 200
        assert hist_sev.json()[0]["classification"] == "MALICIOUS"

        hist_alpha = client.get("/api/scans?sort_by=filename")
        assert hist_alpha.status_code == 200
        assert hist_alpha.json()[0]["filename"] == "eicar.txt"

        # JSON & PDF report downloads
        rj = client.get(f"/api/scans/{d2['scan_id']}/report.json")
        assert rj.status_code == 200
        assert rj.json()["sha256"] == d2["sha256"]

        rp = client.get(f"/api/scans/{d2['scan_id']}/report.pdf")
        assert rp.status_code == 200
        assert rp.content.startswith(b"%PDF-")


def test_reject_empty_upload_and_update_settings(isolated_env):
    with TestClient(app) as client:
        r_empty = client.post("/api/scans/upload", files={"file": ("empty.txt", b"", "text/plain")})
        assert r_empty.status_code == 400

        r_set = client.put("/api/settings", json={"max_file_size_mb": 10})
        assert r_set.status_code == 200
        assert r_set.json()["settings"]["max_file_size_mb"] == "10"

        # Seed demo data & verify dashboard + clear all data
        r_seed = client.post("/api/admin/seed")
        assert r_seed.status_code == 200
        assert r_seed.json()["seeded"] == 15

        dash = client.get("/api/dashboard").json()
        assert dash["total_scans"] == 15
        assert dash["metrics_board"]["30D"]["total"] >= 12

        r_clear = client.delete("/api/admin/data")
        assert r_clear.status_code == 200
        assert client.get("/api/dashboard").json()["total_scans"] == 0
