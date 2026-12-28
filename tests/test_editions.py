"""双入口：企业版 /admin-ui/ 与用户版 /ui/，根路径做选择。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.main import app


@pytest.fixture()
def client(tmp_path):
    db_url = f"sqlite:///{tmp_path}/test_edition.db"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


def test_landing_has_both_entries(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "终端用户版" in r.text and "企业管理版" in r.text
    assert 'href="/ui/"' in r.text and 'href="/admin-ui/"' in r.text


def test_user_page_served(client):
    r = client.get("/ui/")
    assert r.status_code == 200
    assert "智能体 Key" in r.text
    assert "/v1/chat/completions" in r.text


def test_admin_page_served(client):
    r = client.get("/admin-ui/")
    assert r.status_code == 200
    assert "AI Gateway" in r.text
