"""Operator commands: ``python -m app.cli <command>``.

Commands
--------
create-admin     Create (or promote) an admin user and print a new API key once.
dataset-collect  Snapshot new phishing and legitimate pages into data/dataset/.
dataset-stats    Daily intake, sources, hard-negative share and evaluation history of the dataset.
dataset-eval     Score the engine on the dataset (feeds off), record it, list misses.
dataset-kits     Rebuild the phishing-kit fingerprint index the engine matches pages against.
dataset-train    Learn per-signal weights from the dataset; --apply writes them for the engine.
"""
import argparse
import json
import sys

from app.auth import generate_api_key
from app.database import SessionLocal
from app.models import APIKey, User, UserRole


def create_admin(email: str, full_name: str | None) -> str:
    with SessionLocal() as db:
        user = db.query(User).filter_by(email=email).first()
        if user is None:
            user = User(email=email, full_name=full_name, role=UserRole.admin)
            db.add(user)
            db.flush()
        else:
            user.role = UserRole.admin
        raw, key_hash, prefix = generate_api_key()
        db.add(APIKey(user_id=user.id, key_hash=key_hash, key_prefix=prefix, label='cli-admin',
                      role=UserRole.admin, rate_limit_tier='admin', is_active=True))
        db.commit()
        return raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='python -m app.cli')
    commands = parser.add_subparsers(dest='command', required=True)
    admin = commands.add_parser('create-admin', help='create or promote an admin user')
    admin.add_argument('--email')
    admin.add_argument('--name')
    ds = commands.add_parser('dataset-collect', help='snapshot new phishing and legitimate pages')
    ds.add_argument('--phish', type=int, default=200)
    ds.add_argument('--legit', type=int, default=100)
    ds.add_argument('--no-screenshots', action='store_true')
    st = commands.add_parser('dataset-stats', help='print dataset sample counts, daily intake, sources and evaluation history')
    st.add_argument('--days', type=int, default=30, help='days of daily intake to show')
    commands.add_parser('dataset-eval', help='score the engine on the dataset and record the result')
    commands.add_parser('dataset-kits', help='rebuild the phishing-kit fingerprint index (data/engine/kits.json)')
    tr = commands.add_parser('dataset-train', help='learn per-signal weights from the dataset')
    tr.add_argument('--apply', action='store_true', help='write the weights if they beat the current ones on held-out data')
    tr.add_argument('--force', action='store_true', help='with --apply: write them even if they do not')
    args = parser.parse_args(argv)

    if args.command == 'dataset-collect':
        from modules.dataset import collect
        result = collect.run(args.phish, args.legit, screenshots=not args.no_screenshots)
        sys.stdout.write(json.dumps(result, indent=2) + '\n')
    elif args.command == 'dataset-stats':
        from modules.dataset import metrics
        from modules.dataset.store import Store
        store = Store()
        history = [{'at': h['at'], 'samples': h['samples'], **h['held_out']} for h in store.history(30)]
        sys.stdout.write(json.dumps({**metrics.summary(store, args.days), 'evaluations': history}, indent=2, ensure_ascii=False) + '\n')
    elif args.command == 'dataset-eval':
        from modules.dataset import evaluate
        sys.stdout.write(json.dumps(evaluate.run(), indent=2, ensure_ascii=False) + '\n')
    elif args.command == 'dataset-kits':
        from modules.dataset import kits
        sys.stdout.write(json.dumps(kits.build_and_save(), indent=2, ensure_ascii=False) + '\n')
    elif args.command == 'dataset-train':
        from modules.dataset import train
        proposal = train.propose()
        sys.stdout.write(train.describe(proposal) + '\n')
        if args.apply and (proposal.improves or args.force) and proposal.weights:
            train.apply(proposal)
            sys.stdout.write('Puanlar modules/engine/data/weights.json dosyasına yazıldı; motor hemen kullanır.\n')
        elif args.apply:
            sys.stdout.write('Yazılmadı. Zorlamak için --force ekle.\n')
    elif args.command == 'create-admin':
        email = args.email or input('Email: ').strip()
        name = args.name if args.name is not None else (input('Full name (optional): ').strip() or None)
        key = create_admin(email, name)
        sys.stdout.write(f'Admin API key (shown once): {key}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
