"""L0 离线回归：gateway.security.integrity 启动期只读哈希自检（仅告警）。

D3 清理后的契约：完整性模块不采样、不 sleep、不 os._exit、不自动写基线；
基线文件与受保护文件全部重定向到 tmp_path，绝不改写仓库里的 baseline.json。
"""
import hashlib
import json

import pytest

from gateway.security import integrity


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


def test_load_baseline_missing_valid_corrupt_and_non_mapping(project):
    path = integrity._baseline_path()
    assert integrity.load_baseline() == {}

    path.write_text(json.dumps({"other.txt": "abc"}), encoding="utf-8")
    assert integrity.load_baseline() == {"other.txt": "abc"}

    path.write_text("{not-json", encoding="utf-8")
    assert integrity.load_baseline() == {}

    path.write_text('["not", "a", "mapping"]', encoding="utf-8")
    assert integrity.load_baseline() == {}


def test_write_baseline_uses_given_hashes_or_current_hashes(project):
    path = integrity.write_baseline({"b": "2", "a": "1"})
    assert path == integrity._baseline_path()
    assert json.loads(path.read_text(encoding="utf-8")) == {"b": "2", "a": "1"}

    path2 = integrity.write_baseline()
    assert path2 == path
    assert json.loads(path.read_text(encoding="utf-8")) == integrity.compute_current_hashes()


def test_verify_integrity_without_baseline_is_advisory_and_never_writes(project):
    baseline_path = integrity._baseline_path()

    assert integrity.verify_integrity() == (True, [])
    # 启动自检只读：不得自动生成/改写基线文件
    assert not baseline_path.exists()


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


def test_verify_integrity_skips_when_hashing_fails(project, monkeypatch):
    integrity.write_baseline()

    def boom():
        raise OSError("unreadable core file")

    monkeypatch.setattr(integrity, "compute_current_hashes", boom)

    # 自检是提示性的：读文件失败也不得让启动失败
    assert integrity.verify_integrity() == (True, [])


def test_integrity_module_has_no_self_kill_primitives():
    for name in (
        "os",
        "random",
        "time",
        "scattered_check",
        "_on_integrity_failure",
        "_counter",
        "SAMPLE_EVERY_N",
        "RANDOM_SAMPLE",
    ):
        assert not hasattr(integrity, name), name
    assert hasattr(integrity, "verify_integrity")
    assert hasattr(integrity, "CORE_FILES")


def test_core_files_excludes_removed_commercial_modules():
    assert "gateway/main.py" in integrity.CORE_FILES
    assert "gateway/security/integrity.py" in integrity.CORE_FILES
    assert "gateway/security/license.py" not in integrity.CORE_FILES
    assert "gateway/security/machine_id.py" not in integrity.CORE_FILES


def test_repository_baseline_matches_current_core_files():
    """仓库里提交的 baseline.json 必须与当前核心文件一致（改动后需显式重新生成）。"""
    ok, mismatches = integrity.verify_integrity()
    assert ok is True, mismatches
