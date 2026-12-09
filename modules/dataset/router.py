"""Read-only dataset health for operators (admin only; visible in /docs, no UI panel).

GET /api/v2/dataset/stats  intake per day and source, hard-negative share, evaluation history
"""
from fastapi import APIRouter, Depends, Query

from app.auth import require_admin
from app.models import APIKey

from . import metrics
from .store import Store

router = APIRouter(tags=['dataset'])


@router.get('/stats', summary='Dataset intake and evaluation history (admin)')
def stats(days: int = Query(30, ge=1, le=365), api_key: APIKey = Depends(require_admin)) -> dict:
    store = Store()
    history = [{'at': h['at'], 'samples': h['samples'], 'held_out': h.get('held_out'), 'by_source': h.get('by_source', {}),
                'kits': h.get('kits'), 'drift': h.get('drift')} for h in store.history(days)]
    return {**metrics.summary(store, days), 'evaluations': history}
