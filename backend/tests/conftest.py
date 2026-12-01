import os
import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_pixelguard.db"
    tmp_dir = tmp_path / "uploads"
    rules_dir = BACKEND_ROOT / "yara_rules"

    from app.config import settings
    from app.database import init_db
    from app.scanner import pipeline

    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "upload_temp_dir", str(tmp_dir))
    monkeypatch.setattr(settings, "yara_rules_dir", str(rules_dir))
    settings.ensure_dirs()
    init_db(str(db_file))
    pipeline.yara_engine.rules_dir = rules_dir
    pipeline.yara_engine.reload()
    yield tmp_path
