import json,time
from fastapi.testclient import TestClient
from oscore.analyze import report
from oscore.api import create_app
from oscore.fetcher import FetchError
from tests.fixture import fake_fetch
def test_product_report_observed():
    r=report(fake_fetch("https://example.com/item?color=blue"))
    assert r["category"]=="product"
    assert r["products"][0]["offers"][0]["currency"]=="INR"
    assert r["products"][0]["sku"]=="TEST-01"
    assert r["seo"]["links"]=={"internal":1,"external":1,"other":0,"sample_limit":1000,"links_followed":0}
    assert r["score"]["value"]==100 and r["score"]["confidence_percent"]==100
    assert "color=blue" not in json.dumps(r)
    assert "Lighthouse" in str(r["unavailable"])
def test_incomplete_data_unknown():
    f=fake_fetch("https://example.com");f.html=None;r=report(f)
    assert r["score"]["value"] is None and any(c["state"]=="unknown" for c in r["checks"])
    assert r["seo"]["title"] is None
def wait_result(c,identifier):
    for _ in range(50):
        r=c.get("/v1/audits/"+identifier)
        assert r.status_code==200 and r.headers["cache-control"]=="no-store"
        if r.json()["state"] in {"completed","failed"}:return r.json()
        time.sleep(.02)
    raise AssertionError("not completed")
def test_api_job_and_report_persistence(tmp_path):
    db=tmp_path/"reports.sqlite"
    with TestClient(create_app(db,fake_fetch)) as c:
        assert c.get("/health").json()["storage"]=="sqlite"
        assert c.post("/v1/audits",json={"url":"http://127.0.0.1"}).status_code==422
        assert c.post("/v1/audits",content=b"x"*5000).status_code==413
        response=c.post("/v1/audits",json={"url":"https://example.com/item?color=blue"})
        assert response.status_code==202
        identifier=response.json()["id"];r=wait_result(c,identifier)
        assert r["state"]=="completed" and r["report"]["score"]["value"]==100
        assert "color=blue" not in json.dumps(r)
        assert c.get("/v1/audits/invalid").status_code==404
    with TestClient(create_app(db,fake_fetch)) as c:assert c.get("/v1/audits/"+identifier).json()["state"]=="completed"
def test_failed_no_score_and_rate_limit(tmp_path):
    def fail(_):raise FetchError("dns_failed")
    with TestClient(create_app(tmp_path/"reports.sqlite",fail)) as c:
        for i in range(6):
            response=c.post("/v1/audits",json={"url":"https://example.com"})
            assert response.status_code==202
            r=wait_result(c,response.json()["id"]);assert r["state"]=="failed" and r["report"] is None
        assert c.post("/v1/audits",json={"url":"https://example.com"}).status_code==429
