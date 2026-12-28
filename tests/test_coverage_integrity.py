"""L0 离线回归：gateway.security.integrity 核心文件哈希基线与采样校验。

基线文件与受保护文件全部重定向到 tmp_path，绝不改写仓库里的 baseline.json；
生产退出分支通过 monkeypatch os._exit / time.sleep 验证，不真正退出进程。
"""
import hashlib
import json
from types import SimpleNamespace

import pytest

from gateway.security import integrity


@pytest.fixture(autouse=True)
def _reset_sampling_counter(monkeypatch):
    monkeypatch.setattr(integrity, "_counter", 0)


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = tmp_path / "project"
    (root / "gateway").mkdir(parents=True)
    # 用 write_bytes 固定 LF 内容，避免 Windows 文本模式把 \n 转成 \r\n
    (root / "gateway" / "main.py").write_bytes(b"print('main')\n")
    (root / "other.txt").write_bytes(b"other\n")
    monkeypatch.setattr(
        integrity, "CORE_FILES", ["gateway/main.py", "other.txt", "missing.txt"]
    )
    monkeypatch.setattr(integrity, "_project_root", lambda: root)
    monkeypatch.setattr(integrity, "_baseline_path", lambda: tmp_path / "baseline.json")
    return root


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_compute_current_hashes_hashes_files_and_marks_missing(project):
    hashes = integrity.compute_current_hashes()

    assert hashes["gateway/main.py"] == _sha(b"print('main')\n")
    assert hashes["other.txt"] == _sha(b"other\n")
    assert hashes["missing.txt"] == "<missing>"


def test_load_baseline_missing_valid_and_corrupt(project):
    path = integrity._baseline_path()
    assert integrity.load_baseline() == {}

    path.write_text(json.dumps({"other.txt": "abc"}), encoding="utf-8")
    assert integrity.load_baseline() == {"other.txt": "abc"}

    path.write_text("{not-json", encoding="utf-8")
    assert integrity.load_baseline() == {}


def test_write_baseline_uses_given_hashes_or_current_hashes(project):
    path = integrity.write_baseline({"b": "2", "a": "1"})
    assert path == integrity._baseline_path()
    assert json.loads(path.read_text(encoding="utf-8")) == {"b": "2", "a": "1"}

    path2 = integrity.write_baseline()
    assert path2 == path
    assert json.loads(path.read_text(encoding="utf-8")) == integrity.compute_current_hashes()


def test_verify_integrity_without_baseline_writes_only_in_dev_mode(project, monkeypatch):
    monkeypatch.setattr(integrity, "is_dev_mode", lambda: True)

    assert integrity.verify_integrity() == (True, [])
    baseline = json.loads(integrity._baseline_path().read_text(encoding="utf-8"))
    assert baseline == integrity.compute_current_hashes()

    integrity._baseline_path().unlink()
    monkeypatch.setattr(integrity, "is_dev_mode", lambda: False)
    assert integrity.verify_integrity() == (True, [])
    assert not integrity._baseline_path().exists()


def test_verify_integrity_passes_when_all_files_match(project):
    integrity.write_baseline()

    assert integrity.verify_integrity() == (True, [])


def test_verify_integrity_detects_modified_and_missing_files(project):
    integrity.write_baseline()
    (project / "gateway" / "main.py").write_bytes(b"print('tampered')\n")
    (project / "other.txt").unlink()

    ok, mismatches = integrity.verify_integrity()

    assert ok is False
    assert len(mismatches) == 2
    joined = "\n".join(mismatches)
    assert "gateway/main.py: expected=" in joined
    assert "other.txt: expected=" in joined
    assert "actual=<missing>" in joined


def test_integrity_failure_in_dev_mode_only_logs(monkeypatch):
    calls = []
    monkeypatch.setattr(integrity, "is_dev_mode", lambda: True)
    monkeypatch.setattr(
        integrity, "time", SimpleNamespace(sleep=lambda seconds: calls.append(("sleep", seconds)))
    )
    monkeypatch.setattr(
        integrity, "os", SimpleNamespace(_exit=lambda code: calls.append(("exit", code)))
    )

    integrity._on_integrity_failure(["mismatch"])

    assert calls == []


def test_integrity_failure_in_production_sleeps_then_exits(monkeypatch):
    calls = []

    class _ExitCalled(RuntimeError):
        pass

    def fake_exit(code):
        calls.append(("exit", code))
        raise _ExitCalled

    monkeypatch.setattr(integrity, "is_dev_mode", lambda: False)
    monkeypatch.setattr(
        integrity, "time", SimpleNamespace(sleep=lambda seconds: calls.append(("sleep", seconds)))
    )
    monkeypatch.setattr(integrity, "random", SimpleNamespace(uniform=lambda a, b: 0.5))
    monkeypatch.setattr(integrity, "os", SimpleNamespace(_exit=fake_exit))

    with pytest.raises(_ExitCalled):
        integrity._on_integrity_failure(["boom"])

    assert calls == [("sleep", 0.5), ("exit", 1)]


def test_scattered_check_skips_when_not_sampled(monkeypatch):
    calls = []
    monkeypatch.setattr(
        integrity,
        "verify_integrity",
        lambda: calls.append("verify") or (True, []),
    )
    monkeypatch.setattr(integrity, "random", SimpleNamespace(random=lambda: 0.5))

    for _ in range(3):
        integrity.scattered_check("quiet")

    assert calls == []
    assert integrity._counter == 3


def test_scattered_check_triggers_at_counter_boundary(monkeypatch):
    calls = []
    monkeypatch.setattr(integrity, "_counter", integrity.SAMPLE_EVERY_N - 1)
    monkeypatch.setattr(
        integrity,
        "verify_integrity",
        lambda: calls.append("verify") or (True, []),
    )
    monkeypatch.setattr(integrity, "random", SimpleNamespace(random=lambda: 0.5))

    integrity.scattered_check("counter")

    assert calls == ["verify"]
    assert integrity._counter == integrity.SAMPLE_EVERY_N

    integrity.scattered_check("after")
    assert calls == ["verify"]


def test_scattered_check_triggers_on_random_sample_and_calls_failure_handler(monkeypatch):
    failures = []
    monkeypatch.setattr(integrity, "verify_integrity", lambda: (False, ["mismatch-a"]))
    monkeypatch.setattr(integrity, "random", SimpleNamespace(random=lambda: 0.0))
    monkeypatch.setattr(
        integrity, "_on_integrity_failure", lambda reasons: failures.append(reasons)
    )

    integrity.scattered_check("boot")

    assert failures == [["@boot", "mismatch-a"]]
    assert integrity._counter == 1


def test_scattered_check_swallows_verification_exceptions(monkeypatch):
    def boom():
        raise RuntimeError("baseline unreadable")

    monkeypatch.setattr(integrity, "verify_integrity", boom)
    monkeypatch.setattr(integrity, "random", SimpleNamespace(random=lambda: 0.0))

    integrity.scattered_check("boom")  # 不应向外抛异常

    assert integrity._counter == 1
