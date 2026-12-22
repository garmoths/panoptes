"""Operator commands: ``python -m app.cli <command>``.

Commands
--------
create-admin     Create (or promote) an admin user and print a new API key once.
dataset-collect  Snapshot new phishing and legitimate pages into data/dataset/.
dataset-stats    Daily intake, sources, hard-negative share and evaluation history of the dataset.
dataset-eval     Score the engine on the dataset (feeds off), record it, list misses.
learn            Retrain Panoptes from the lists and samples on disk; the result is kept only if it is better.
dataset-kits     Rebuild the phishing-kit fingerprint index the engine matches pages against.
network-update   Download the offline IP-to-ASN table used by the hosting signal.
dataset-network  Learn risky hosting networks; show certificate/DNS/hosting distributions.
brand-refs       Rebuild the visual brand references (perceptual hashes of real login pages).
dataset-visual   Hash icons and screenshots of samples captured before visual matching.
dataset-propose  Fit weights now; write a proposal under data/dataset/proposals/ if they are better.
dataset-apply-proposal  Apply a reviewed proposal file.
dataset-prune    Delete the oldest samples until the dataset fits DATASET_MAX_MB.
dataset-readme   Rewrite README's Accuracy table from the last evaluation.
dataset-train    Learn per-signal weights from the dataset; --apply writes them for the engine.
                 --model trains the explainable boosted model on top of the rules instead.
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
    dk = commands.add_parser('dataset-kits', help='rebuild the phishing-kit and source-code indexes (data/engine/kits.json, source_index.json)')
    dk.add_argument('--brand-sources', action='store_true', help='also rebuild the brand login pages shipped with the engine')
    commands.add_parser('learn', help='retrain Panoptes now from the lists and samples on disk; keeps the result only if it is better')
    commands.add_parser('dataset-propose', help='fit new weights now and write a proposal if they beat the current ones')
    commands.add_parser('network-update', help='download the free offline IP-to-ASN table (iptoasn.com, ~9 MB)')
    commands.add_parser('telegram-bot', help='run the Telegram bot alone (./run.sh starts it by itself; needs TELEGRAM_BOT_TOKEN)')
    commands.add_parser('ocr-models', help='download the two OCR models that read screenshots (GitHub, 9 MB)')
    dn = commands.add_parser('dataset-network', help='learn risky hosting networks and show infrastructure distributions')
    dn.add_argument('--backfill', action='store_true', help='first look up samples captured before network data existed')
    br = commands.add_parser('brand-refs', help='rebuild visual brand references from the real login pages (needs Playwright)')
    br.add_argument('--brands', help='only these brands (names or domains, comma separated); the other references are kept')
    br.add_argument('--mobile-only', action='store_true', help='one phone screenshot per page instead of two (half the data)')
    vis = commands.add_parser('dataset-visual', help='hash icons and stored screenshots of older samples')
    vis.add_argument('--measure', action='store_true', help='report visual_brand coverage on impersonating phishing samples')
    vis.add_argument('--shots', action='store_true', help='retake failed screenshots of samples captured in the last 24 h')
    vis.add_argument('--learn', action='store_true', help='learn clone looks (screenshots/icons on 2+ phishing domains)')
    ap = commands.add_parser('dataset-apply-proposal', help='apply a reviewed weight proposal (data/dataset/proposals/...json)')
    ap.add_argument('path')
    commands.add_parser('dataset-prune', help='delete the oldest samples until the dataset fits DATASET_MAX_MB')
    rd = commands.add_parser('dataset-readme', help='rewrite the README Accuracy table from the last evaluation')
    rd.add_argument('--path', default='README.md')
    tr = commands.add_parser('dataset-train', help='learn per-signal weights from the dataset')
    tr.add_argument('--apply', action='store_true', help='write the weights if they beat the current ones on held-out data')
    tr.add_argument('--force', action='store_true', help='with --apply: write them even if they do not')
    tr.add_argument('--model', action='store_true', help='train the boosted model on top of the rules (data/engine/model.json)')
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
    elif args.command == 'learn':
        from modules.dataset import self_learning
        sys.stdout.write(self_learning.describe(self_learning.run()) + '\n')
    elif args.command == 'dataset-kits':
        from modules.dataset import kits
        sys.stdout.write(json.dumps(kits.build_and_save(brand_sources=args.brand_sources), indent=2, ensure_ascii=False) + '\n')
    elif args.command == 'network-update':
        from modules.engine import network_signals
        sys.stdout.write(f'{network_signals.update_asn_table()} IP aralığı yüklendi: {network_signals.ASN_TABLE}\n')
    elif args.command == 'telegram-bot':
        import logging

        from app.config import get_settings
        from modules import telegram_bot
        token = get_settings().telegram_bot_token
        if not token:
            sys.stderr.write('TELEGRAM_BOT_TOKEN boş; bot başlatılmadı.\n')
            return 1
        logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
        logging.getLogger('urllib3').setLevel(logging.WARNING)   # its debug lines contain the token
        try:
            telegram_bot.run(token)
        except KeyboardInterrupt:
            pass
    elif args.command == 'ocr-models':
        from modules.engine import extract
        sys.stdout.write(f'OCR modelleri hazır: {extract.download_models()}\n')
    elif args.command == 'dataset-network':
        from modules.dataset import network
        from modules.dataset.store import Store
        store = Store()
        if args.backfill:
            sys.stdout.write(f'{network.backfill(store)} örneğe ağ bilgisi eklendi.\n')
        sys.stdout.write(json.dumps(network.build_and_save(store), indent=2, ensure_ascii=False) + '\n')
    elif args.command == 'brand-refs':
        from modules.dataset import visual
        options: dict = {'urls': visual.pages_of(args.brands.split(',')), 'add': True} if args.brands else {}
        if args.mobile_only:
            options['profiles'] = ('mobile_tr',)
        sys.stdout.write(json.dumps(visual.build_refs(**options), indent=2, ensure_ascii=False) + '\n')
    elif args.command == 'dataset-visual':
        from modules.dataset import visual
        from modules.dataset.store import Store
        if args.shots:
            from modules.dataset.collect import missing_shots
            sys.stdout.write(f'{missing_shots(Store())} örneğin eksik ekran görüntüsü alındı.\n')
        elif args.learn:
            sys.stdout.write(json.dumps(visual.build_learned(Store()), indent=2, ensure_ascii=False) + '\n')
        elif args.measure:
            sys.stdout.write(json.dumps(visual.measure(Store()), indent=2, ensure_ascii=False) + '\n')
        else:
            sys.stdout.write(f'{visual.backfill(Store())} örneğe görsel iz eklendi.\n')
    elif args.command == 'dataset-propose':
        from modules.dataset import loop
        path = loop.weekly_proposal()
        sys.stdout.write(f'Öneri yazıldı: {path}\n' if path else 'Daha iyi puan bulunamadı; öneri yazılmadı.\n')
    elif args.command == 'dataset-apply-proposal':
        from pathlib import Path

        from modules.dataset import loop
        weights = loop.apply_proposal(Path(args.path))
        sys.stdout.write(f'{len(weights)} sinyalin puanı uygulandı; motor hemen kullanır.\n')
    elif args.command == 'dataset-prune':
        from app.config import get_settings
        from modules.dataset import loop
        from modules.dataset.store import Store
        sys.stdout.write(json.dumps(loop.prune(Store(), get_settings().dataset_max_mb * 1024 * 1024), indent=2) + '\n')
    elif args.command == 'dataset-readme':
        from pathlib import Path

        from modules.dataset import loop
        from modules.dataset.store import Store
        last = Store().history(1)
        if not last:
            sys.stdout.write('Henüz ölçüm yok: önce dataset-eval çalıştır.\n')
            return 1
        ok = loop.update_readme(Path(args.path), last[0])
        sys.stdout.write('README güncellendi.\n' if ok else 'README içinde accuracy işaretleri bulunamadı.\n')
        return 0 if ok else 1
    elif args.command == 'dataset-train' and args.model:
        from modules.dataset import model
        report = model.build()
        sys.stdout.write(model.describe(report) + '\n')
        if report.model is None:
            return 1
        if args.apply and (model.accepted(report) or args.force):
            model.save(report.model)
            sys.stdout.write('Model data/engine/model.json dosyasına yazıldı; motor hemen kullanır (silmek kurallara döner).\n')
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
