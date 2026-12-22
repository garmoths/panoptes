"""Brands that phishing kits impersonate, with the domains each brand really owns.

The core rule of the engine: a brand appearing on a page or in a URL is only
suspicious when the page is *not* served from one of that brand's domains.
"""
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


@dataclass(frozen=True)
class Brand:
    name: str
    domains: tuple[str, ...]   # registrable domains the brand owns
    keywords: tuple[str, ...]  # lowercase, ASCII-folded tokens that name the brand


def _b(name: str, domains: str, keywords: str) -> Brand:
    return Brand(name, tuple(domains.split()), tuple(keywords.split()))


BRANDS: tuple[Brand, ...] = (
    # Türkiye: banks and payments
    _b('Garanti BBVA', 'garantibbva.com.tr garanti.com.tr garantibbva.com bonus.com.tr', 'garanti garantibbva bonuscard'),
    _b('Ziraat Bankası', 'ziraatbank.com.tr ziraat.com.tr ziraatkatilim.com.tr', 'ziraat ziraatbank'),
    _b('İş Bankası', 'isbank.com.tr maximum.com.tr', 'isbank isbankasi maximum'),
    _b('Akbank', 'akbank.com akbank.com.tr axess.com.tr', 'akbank axess'),
    _b('Yapı Kredi', 'yapikredi.com.tr worldcard.com.tr', 'yapikredi worldcard'),
    _b('VakıfBank', 'vakifbank.com.tr vakifkatilim.com.tr', 'vakifbank'),
    _b('Halkbank', 'halkbank.com.tr paraf.com.tr', 'halkbank'),
    _b('QNB', 'qnb.com.tr qnbfinansbank.com cardfinans.com.tr enpara.com', 'qnb finansbank enpara cardfinans'),
    _b('DenizBank', 'denizbank.com fastpay.com.tr', 'denizbank'),
    _b('TEB', 'teb.com.tr cepteteb.com.tr', 'cepteteb'),
    _b('ING', 'ing.com.tr ing.com', 'ingbank'),
    _b('Kuveyt Türk', 'kuveytturk.com.tr', 'kuveytturk'),
    _b('Papara', 'papara.com', 'papara'),
    _b('ininal', 'ininal.com', 'ininal'),
    # Türkiye: state
    _b('e-Devlet', 'turkiye.gov.tr', 'edevlet turkiyegov'),
    _b('Gelir İdaresi', 'gib.gov.tr', 'gib gelirler'),
    _b('SGK', 'sgk.gov.tr', 'sgk'),
    _b('HGS / KGM', 'kgm.gov.tr', 'hgs kgm'),
    # Türkiye: cargo, retail, telecom
    _b('PTT', 'ptt.gov.tr pttkargo.com.tr pttavm.com', 'ptt pttkargo'),
    _b('Yurtiçi Kargo', 'yurticikargo.com', 'yurtici yurticikargo'),
    _b('Aras Kargo', 'araskargo.com.tr', 'araskargo'),
    _b('MNG Kargo', 'mngkargo.com.tr', 'mngkargo'),
    _b('Sürat Kargo', 'suratkargo.com.tr', 'suratkargo'),
    _b('Trendyol', 'trendyol.com trendyolexpress.com trendyolgo.com', 'trendyol'),
    _b('Hepsiburada', 'hepsiburada.com', 'hepsiburada'),
    _b('n11', 'n11.com', 'n11'),
    _b('Getir', 'getir.com', 'getir'),
    _b('Turkcell', 'turkcell.com.tr', 'turkcell'),
    _b('Vodafone', 'vodafone.com.tr vodafone.com', 'vodafone'),
    _b('Türk Telekom', 'turktelekom.com.tr', 'turktelekom'),
    _b('Türk Hava Yolları', 'turkishairlines.com thy.com', 'turkishairlines milessmiles'),
    # Türkiye: often imitated in fake shop, investment, car rental and "ceza sorgulama" sites
    _b('BİM', 'bim.com.tr', 'bimaktuel bimmarket bimindirim'),
    _b('A101', 'a101.com.tr', 'a101'),
    _b('ŞOK Market', 'sokmarket.com.tr', 'sokmarket ceptesok'),
    _b('Migros', 'migros.com.tr migros.ch', 'migros'),
    _b('CarrefourSA', 'carrefoursa.com', 'carrefoursa'),
    _b('Tarım Kredi Koop Market', 'tkkoop.com.tr tarimkredi.org.tr kooperatifmarket.com.tr', 'tarimkredi tkkoop koopmarket kooperatifmarket tarimkoop'),
    _b('sahibinden.com', 'sahibinden.com', 'sahibinden'),
    _b('BtcTurk', 'btcturk.com', 'btcturk'),
    _b('Paribu', 'paribu.com', 'paribu'),
    _b('ICRYPEX', 'icrypex.com', 'icrypex'),
    _b('PayTR', 'paytr.com', 'paytr'),
    _b('iyzico', 'iyzico.com', 'iyzico'),
    _b('Tosla', 'tosla.com', 'tosla'),
    _b('Koçfinans', 'kocfinans.com.tr', 'kocfinans'),
    _b('Avis', 'avis.com.tr avis.com', 'avis'),
    _b('Etstur', 'etstur.com', 'etstur'),
    _b('Pegasus', 'flypgs.com', 'flypgs'),
    _b('Togg', 'togg.com.tr', 'togg'),
    _b('ASELSAN', 'aselsan.com aselsan.com.tr', 'aselsan'),
    _b('TÜVTÜRK', 'tuvturk.com.tr', 'tuvturk'),
    _b('MHRS', 'mhrs.gov.tr', 'mhrs'),
    _b('UYAP', 'uyap.gov.tr', 'uyap'),
    _b('Merkez Bankası', 'tcmb.gov.tr', 'tcmb'),
    # Global
    _b('PayPal', 'paypal.com paypal.me', 'paypal'),
    _b('Apple', 'apple.com icloud.com me.com', 'apple icloud appleid itunes'),
    _b('Microsoft', 'aka.ms microsoft.com live.com outlook.com office.com office365.com microsoftonline.com sharepoint.com onedrive.com cloud.microsoft', 'microsoft outlook office365 onedrive sharepoint hotmail'),
    _b('Google', 'google.com gmail.com youtube.com', 'google gmail'),
    _b('Meta', 'facebook.com fb.com meta.com facebookmail.com', 'facebook'),
    _b('Instagram', 'instagram.com', 'instagram'),
    _b('WhatsApp', 'whatsapp.com whatsapp.net', 'whatsapp'),
    _b('Netflix', 'netflix.com', 'netflix'),
    _b('Amazon', 'amazon.com amazon.com.tr amazon.de amazon.co.uk', 'amazon'),
    _b('DHL', 'dhl.com dhl.com.tr', 'dhl'),
    _b('FedEx', 'fedex.com', 'fedex'),
    _b('UPS', 'ups.com', 'upsdelivery'),
    _b('Binance', 'binance.com binance.tr', 'binance'),
    _b('Coinbase', 'coinbase.com', 'coinbase'),
    _b('MetaMask', 'metamask.io', 'metamask'),
    _b('Steam', 'steampowered.com steamcommunity.com', 'steam steamcommunity'),
    _b('Roblox', 'roblox.com', 'roblox'),
    _b('Discord', 'discord.com discord.gg', 'discord'),
    _b('Telegram', 'telegram.org t.me', 'telegram'),
    _b('LinkedIn', 'linkedin.com', 'linkedin'),
    _b('Adobe', 'adobe.com', 'adobe'),
    _b('Dropbox', 'dropbox.com', 'dropbox'),
    _b('DocuSign', 'docusign.com docusign.net', 'docusign'),
    _b('Wells Fargo', 'wellsfargo.com', 'wellsfargo'),
    _b('Chase', 'chase.com', 'jpmorganchase chaseonline'),
    _b('Bank of America', 'bankofamerica.com', 'bankofamerica'),
    _b('Spotify', 'spotify.com', 'spotify'),
    _b('X / Twitter', 'x.com twitter.com', 'twitter'),
    _b('TikTok', 'tiktok.com', 'tiktok'),
    _b('Booking.com', 'booking.com', 'booking'),
    _b('Airbnb', 'airbnb.com', 'airbnb'),
    _b('AT&T', 'att.com att.net', 'attmail'),
    _b('Yahoo', 'yahoo.com', 'yahoo'),
    _b('Webmail / cPanel', '', 'webmail roundcube cpanel zimbra'),
    # Commonly impersonated worldwide (APWG / vendor brand reports): post, banks, crypto, retail, games.
    _b('USPS', 'usps.com', 'usps'),
    _b('Royal Mail', 'royalmail.com', 'royalmail'),
    _b('La Poste', 'laposte.fr laposte.net', 'laposte colissimo'),
    _b('Correos', 'correos.es', 'correos'),
    _b('SEUR', 'seur.com', 'seur'),
    _b('Poste Italiane', 'poste.it', 'posteitaliane'),
    _b('Canada Post', 'canadapost-postescanada.ca canadapost.ca', 'canadapost'),
    _b('Australia Post', 'auspost.com.au', 'auspost'),
    _b('Sparkasse', 'sparkasse.de', 'sparkasse'),
    _b('Volksbank', 'volksbank.de vr.de', 'volksbank raiffeisenbank'),
    _b('Commerzbank', 'commerzbank.de', 'commerzbank'),
    _b('Deutsche Bank', 'deutsche-bank.de db.com', 'deutschebank'),
    _b('Santander', 'santander.com santander.co.uk santander.com.br santander.es', 'santander'),
    _b('BBVA', 'bbva.com bbva.es bbva.mx', 'bbva'),
    _b('CaixaBank', 'caixabank.es caixabank.com', 'caixabank'),
    _b('BNP Paribas', 'bnpparibas.com bnpparibas.fr', 'bnpparibas'),
    _b('Crédit Agricole', 'credit-agricole.fr', 'creditagricole'),
    _b('HSBC', 'hsbc.com hsbc.co.uk', 'hsbc'),
    _b('Barclays', 'barclays.co.uk barclays.com', 'barclays'),
    _b('Lloyds', 'lloydsbank.com', 'lloydsbank'),
    _b('NatWest', 'natwest.com', 'natwest'),
    _b('Citi', 'citi.com citibank.com', 'citibank'),
    _b('Capital One', 'capitalone.com', 'capitalone'),
    _b('US Bank', 'usbank.com', 'usbank'),
    _b('Fidelity', 'fidelity.com', 'fidelity netbenefits'),
    _b('Charles Schwab', 'schwab.com', 'schwab'),
    _b('Venmo', 'venmo.com', 'venmo'),
    _b('Cash App', 'cash.app', 'cashapp'),
    _b('Zelle', 'zellepay.com', 'zelle'),
    _b('Interac', 'interac.ca', 'interac'),
    _b('Itaú', 'itau.com.br', 'itau'),
    _b('Bradesco', 'bradesco.com.br', 'bradesco'),
    _b('Banco do Brasil', 'bb.com.br', 'bancodobrasil'),
    _b('Caixa', 'caixa.gov.br', 'caixa'),
    _b('Nubank', 'nubank.com.br', 'nubank'),
    _b('Mercado Libre', 'mercadolibre.com mercadopago.com mercadolivre.com.br', 'mercadolibre mercadopago mercadolivre'),
    _b('Banrural', 'banrural.com.gt', 'banrural'),
    _b('Uphold', 'uphold.com', 'uphold'),
    _b('Kraken', 'kraken.com', 'kraken'),
    _b('Crypto.com', 'crypto.com', 'cryptocom'),
    _b('Trust Wallet', 'trustwallet.com', 'trustwallet'),
    _b('Ledger', 'ledger.com', 'ledger ledgerlive'),
    _b('Trezor', 'trezor.io', 'trezor'),
    _b('OKX', 'okx.com', 'okx'),
    _b('Bybit', 'bybit.com', 'bybit'),
    _b('KuCoin', 'kucoin.com', 'kucoin'),
    _b('Exodus', 'exodus.com', 'exodus'),
    _b('OpenSea', 'opensea.io', 'opensea'),
    _b('Uniswap', 'uniswap.org', 'uniswap'),
    _b('AOL', 'aol.com', 'aol'),
    _b('GoDaddy', 'godaddy.com', 'godaddy'),
    _b('Zoom', 'zoom.us', 'zoom'),
    _b('Webex', 'webex.com', 'webex'),
    _b('Slack', 'slack.com', 'slack'),
    _b('Shopify', 'shopify.com', 'shopify'),
    _b('eBay', 'ebay.com ebay.co.uk ebay.de', 'ebay'),
    _b('AliExpress', 'aliexpress.com alibaba.com', 'aliexpress alibaba'),
    _b('Walmart', 'walmart.com', 'walmart'),
    _b('Costco', 'costco.com', 'costco'),
    _b('IRS', 'irs.gov', 'irs'),
    _b('HMRC / GOV.UK', 'gov.uk', 'hmrc govuk'),
    _b('myGov', 'my.gov.au', 'mygov'),
    _b('Orange', 'orange.fr orange.com', 'orange'),
    _b('Movistar', 'movistar.es', 'movistar'),
    _b('Telstra', 'telstra.com.au', 'telstra'),
    _b('Garena / Free Fire', 'garena.com ff.garena.com', 'garena freefire'),
    _b('Epic Games', 'epicgames.com', 'epicgames fortnite'),
    _b('PlayStation', 'playstation.com sony.com', 'playstation'),
    _b('Xbox', 'xbox.com', 'xbox'),
    _b('Nintendo', 'nintendo.com', 'nintendo'),
    _b('Riot Games', 'riotgames.com leagueoflegends.com', 'riotgames valorant'),
)

#: Free names that follow a home connection (dynamic DNS) or are given away without a check. Anyone gets one in a
#: minute; an honest business does not send customers there.
FREE_NAMES = frozenset('''
duckdns.org ddns.net hopto.org zapto.org sytes.net myftp.org myftp.biz serveftp.com servehttp.com redirectme.net bounceme.net
gotdns.ch webhop.me ddnsking.com 3utilities.com viewdns.net onthewifi.com giize.com mywire.org ooguy.com gleeze.com theworkpc.com
loseyourip.com freeddns.org accesscam.org camdvr.org casacam.net kozow.com webredirect.org ddnsfree.com ddnsgeek.com 1cooldns.com
4cloud.click bumbleshrimp.com blogdns.com dyndns.org homeip.net dnsalias.com homelinux.com is-a-geek.com my-homeip.de
myonlineportal.net myonlineportal.ch mooo.com chickenkiller.com ignorelist.com strangled.net crabdance.com jumpingcrab.com
dynv6.net nsupdate.info ydns.eu abrdns.com opik.net pc.ci xyz.ci cc.cd new.tg ccwu.cc eu.org
'''.split())

#: Platforms where anyone can publish a site under the platform's own domain.
#: A brand name on these is never the brand's real site.
SHARED_HOSTS = frozenset('''
blogspot.com weebly.com weeblysite.com wixsite.com wix.com editorx.io 000webhostapp.com firebaseapp.com web.app
pages.dev workers.dev vercel.app netlify.app github.io gitlab.io glitch.me 4everland.app bolt.host replit.app
repl.co onrender.com herokuapp.com azurewebsites.net windows.net appspot.com myfreesites.net page.tl square.site
godaddysites.com webflow.io framer.website framer.app carrd.co strikingly.com mystrikingly.com jimdosite.com
yolasite.com site123.me ukit.me tilda.ws notion.site ipfs.io dweb.link cloudflare-ipfs.com fleek.co r2.dev
amazonaws.com cloudfront.net googleusercontent.com storage.googleapis.com firebasestorage.googleapis.com
web.core.windows.net blob.core.windows.net sharepoint.com wordpress.com wpcomstaging.com ngrok.io ngrok-free.app
trycloudflare.com surge.sh hostingersite.com typedream.app codeanyapp.com lovable.app bubbleapps.io
gitbook.io linktr.ee tr.ee beacons.ai contaboserver.net vultrusercontent.com
'''.split()) | FREE_NAMES

#: Google, Microsoft, ... hosts that serve user content under the brand's own domain.
USER_CONTENT_HOSTS = frozenset('sites.google.com docs.google.com forms.gle drive.google.com forms.office.com'.split())


@lru_cache(maxsize=1)
def known_good() -> frozenset[str]:
    path = Path(__file__).with_name('data') / 'known_good.txt'
    lines = (line.strip() for line in path.read_text(encoding='utf-8').splitlines())
    official = {d for b in BRANDS for d in b.domains}
    return frozenset({line for line in lines if line and not line.startswith('#')} | official)


def brand_for_domain(registrable: str) -> Brand | None:
    return next((b for b in BRANDS if registrable in b.domains), None)
