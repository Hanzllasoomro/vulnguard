"""FastAPI endpoint tests using TestClient."""


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["model_ready"] is True
    assert body["dataset"]["total"] > 0


def test_detect_vulnerable(client):
    r = client.post("/api/detect", json={
        "code": 'def q(u):\n    cur.execute("SELECT * FROM t WHERE n=" + u)\n',
        "language": "python",
    })
    assert r.status_code == 200
    body = r.json()
    assert body["is_vulnerable"] is True
    assert body["predicted_cwe"] == "CWE-89"
    assert "signals" in body and "metrics" in body


def test_detect_safe(client):
    r = client.post("/api/detect", json={
        "code": "def add(a, b):\n    return a + b\n", "language": "python"})
    assert r.status_code == 200
    assert r.json()["is_vulnerable"] is False


def test_detect_auto_language(client):
    r = client.post("/api/detect", json={
        "code": "#include <string.h>\nvoid f(char* s){ char b[8]; strcpy(b, s); }",
        "language": "auto",
    })
    assert r.status_code == 200
    body = r.json()
    assert body["language"] == "c"
    assert body["language_auto_detected"] is True
    assert body["is_vulnerable"] is True


def test_detect_language_endpoint(client):
    r = client.post("/api/detect-language", json={
        "code": "public class A { public static void main(String[] a){ System.out.println(1); } }"})
    assert r.status_code == 200
    body = r.json()
    assert body["language"] == "java"
    assert 0.0 <= body["confidence"] <= 1.0


def test_match_endpoint(client):
    r = client.post("/api/match", json={
        "code": "void f(char*s){char b[8]; strcpy(b,s);}", "language": "c", "top_k": 3})
    assert r.status_code == 200
    assert isinstance(r.json()["matches"], list)


def test_stats_endpoint(client):
    r = client.get("/api/stats")
    assert r.status_code == 200
    body = r.json()
    assert "dataset" in body and "detectors" in body
    assert "tfidf_lr" in body["detectors"]


def test_analytics_endpoint(client):
    r = client.get("/api/analytics")
    assert r.status_code == 200
    assert "cwe_distribution" in r.json()


def test_cwe_catalog(client):
    r = client.get("/api/cwe-catalog")
    assert r.status_code == 200
    assert "CWE-89" in r.json()


def test_dashboard_served(client):
    assert client.get("/app/").status_code == 200
