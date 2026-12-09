"""Files the application reads at runtime must be in git, not only on the developer's disk.

A broad ``data/`` ignore rule once hid modules/engine/data/known_good.txt: every fresh
clone crashed on the first check while the original machine kept passing.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

RUNTIME_FILES = [
    'modules/engine/data/known_good.txt',
]


@pytest.mark.skipif(shutil.which('git') is None or not (ROOT / '.git').exists(), reason='needs a git checkout')
@pytest.mark.parametrize('path', RUNTIME_FILES)
def test_runtime_file_is_not_git_ignored(path):
    ignored = subprocess.run(['git', 'check-ignore', '-q', path], cwd=ROOT).returncode == 0
    assert not ignored, f'{path} is read at runtime but .gitignore hides it from the repository'


def test_runtime_data_dir_stays_ignored():
    if shutil.which('git') is None or not (ROOT / '.git').exists():
        pytest.skip('needs a git checkout')
    assert subprocess.run(['git', 'check-ignore', '-q', 'data/dataset/index.db'], cwd=ROOT).returncode == 0


def test_numpy_is_declared_for_dataset_training():
    assert any(line.startswith('numpy==') for line in (ROOT / 'requirements.txt').read_text().splitlines())


def test_tests_never_touch_the_real_dataset(tmp_path):
    """A job test once opened data/dataset/ through Store() and migrated the real index."""
    from modules.dataset.store import Store
    assert Store().root == tmp_path / 'dataset'
    assert (ROOT / 'data' / 'dataset') != Store().root


def test_pillow_is_declared_for_visual_matching():
    assert any(line.startswith('pillow==') for line in (ROOT / 'requirements.txt').read_text().splitlines())
