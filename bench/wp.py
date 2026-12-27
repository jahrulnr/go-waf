#!/usr/bin/env python3
"""Drives a throwaway WordPress through "wafbench record" the way browsers do.
See README.md. usage: SRC=folder/with/clones python3 wp.py a|b"""
import os, sys, re, random, json, html, glob, threading, time, urllib.parse as up
from html.parser import HTMLParser
from concurrent.futures import ThreadPoolExecutor
import requests
W = sys.argv[1]; BASE = {'a': 'http://127.0.0.1:9101', 'b': 'http://127.0.0.1:9102'}[W]
R = random.Random({'a': 11, 'b': 22}[W])
H = os.environ['SRC'].rstrip('/')+'/'
GW = os.environ.get('GOWAF', '..').rstrip('/')
PW = os.environ.get('LAB_PASSWORD', 'lab-password')

def md_sections(files, lo=80, hi=6000):
    out = []
    for f in files:
        try: t = open(f, encoding='utf-8', errors='ignore').read()
        except OSError: continue
        for s in re.split(r'\n(?=#+ )', t):
            s = s.strip()
            if lo < len(s) < hi: out.append(s)
    return out
if W == 'a':
    tl = glob.glob(H+'tldr-pages/tldr/pages/common/*.md') + glob.glob(H+'tldr-pages/tldr/pages.id/common/*.md') + glob.glob(H+'tldr-pages/tldr/pages/linux/*.md')
    R.shuffle(tl); MD = md_sections(tl[:1500]) + md_sections(glob.glob(H+'rust-lang/book/src/*.md'))
    TITLES = [re.sub(r'^#+ ', '', m.split('\n')[0]) for m in MD]
else:
    MD = md_sections(glob.glob(H+'laravel/docs/*.md')) + md_sections([H+'rocklobster-in/contact-form-7/readme.txt'])
    TITLES = [re.sub(r'^#+ ', '', m.split('\n')[0]) for m in MD]
R.shuffle(MD)
SENT = [s.strip() for m in MD for s in re.split(r'(?<=[.!?:])\s+|\n+', m) if 12 < len(s.strip()) < 300]
SEARCH = {
 'a': ["resep rendang padang", "cara install nginx di ubuntu 24.04", "bash script backup mysql", "O'Reilly linux book", "harga < 500rb", "C++ vs C#", "c'est la vie", "tutorial docker-compose && traefik", "select kursi kantor", "union jack flag", "drop shipping", "50% off & free ongkir", "what's the best shell for macOS?", "rm -rf aman gak?", "php exec() alternative", "wp-config.php permission", "tips & trik", "sepatu nike air max 90 / 95", "apa itu cmd di windows", "\"kopi susu\" jakarta", "order by date wordpress", "kode promo #GAJIAN50", "10 or 20 inch?", "null pointer", "javascript: the good parts", "a/b testing", "rock 'n' roll", "email@domain.com", "ikan bakar (pedas)", "1+1=2", "laptop ram 16gb; ssd 512gb"],
 'b': ["cara deploy laravel di vps", "eloquent where or where", "d'artagnan", "case when in mysql", "alert dialog react", "docker exec bash", "AT&T cellular", "jual beli & sewa rumah", "script nikah adat jawa", "having fun with php", "insert into heart meaning", "cat 6 cable", "ping pong table", "id card murah", "wget vs curl", "sleep(8) hours benefits", "from table to farm", "http://example.com/page?id=5", "rumah tipe 36/72", "<title> tag seo", "json_encode() utf8", "what is 'or' gate", "admin'dan user", "update set top box", "table where to buy", "eval sheet guru", "system of a down", "ifconfig | grep ip", "$100 gift ideas", "kaos polos -- grosir", "obat batuk anak 2 tahun?"]}[W]
UAS = {
 'a': ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36","Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15","Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0","Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36","Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1","Mozilla/5.0 (Linux; Android 14; SM-A546E Build/UP1A.231005.007; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/141.0.7390.122 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/533.0.0.47.109;]","Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)","Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"],
 'b': ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0","Mozilla/5.0 (iPhone; CPU iPhone OS 17_5_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 361.0.0.35.82 (iPhone14,5; iOS 17_5_1; id_ID; id; scale=3.00; 1170x2532; 674117118) NW/3","Mozilla/5.0 (Linux; U; Android 13; id-id; Redmi Note 12 Build/TKQ1.221114.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/112.0.5615.136 Mobile Safari/537.36 XiaoMi/MiuiBrowser/14.10.1-gn","Mozilla/5.0 (Linux; Android 13; CPH2387 Build/TP1A.220905.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/140.0.7339.51 Mobile Safari/537.36 musical_ly_2023906030 BytedanceWebview/d8a21c6","Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0","WhatsApp/2.24.20.89 A","facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)","Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)","Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0; .NET4.0C; .NET4.0E) like Gecko","TelegramBot (like TwitterBot)"]}[W]
app_clarity = W != 'x'
b64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
tok = lambda n: ''.join(R.choice(b64) for _ in range(n))
def referer():
    return R.choice([None, 'https://www.google.com/', 'https://www.google.co.id/search?q='+up.quote_plus(R.choice(SEARCH)), 'https://www.bing.com/search?q='+up.quote_plus(R.choice(SEARCH))+'&form=QBLH', 'https://l.facebook.com/l.php?u=https%3A%2F%2Fblog.example.com%2F%3Ffbclid%3D'+tok(61)+'&h=AT'+tok(80), 'https://t.co/'+tok(10), 'android-app://com.google.android.gm/', 'https://duckduckgo.com/', 'https://www.instagram.com/', 'https://www.tokopedia.com/search?st=product&q='+up.quote(R.choice(SEARCH)), 'https://blog.example.com/?s='+up.quote_plus(R.choice(SEARCH))])
def track():
    return R.choice(['', '', '?fbclid='+tok(61), '?gclid=Cj0KCQ'+tok(80)+'_wcB&gad_source=1', '?utm_source=newsletter&utm_medium=email&utm_campaign='+up.quote_plus(R.choice(SEARCH)), '?utm_source=ig&utm_medium=social&utm_content=link_in_bio&igsh='+tok(20)+'%3D%3D', '?replytocom=1', '?amp=1', '?srsltid=AfmBO'+tok(50)])
def cookies():
    c = {'_ga': f'GA1.1.{R.randint(10**8,10**9)}.17{R.randint(10**7,10**8)}', '_ga_'+tok(10).upper().replace('-','A').replace('_','B'): f'GS2.1.s1766{R.randint(10**5,10**6)}$o{R.randint(1,9)}$g1$t1766{R.randint(10**5,10**6)}$j60$l0$h0'}
    if R.random() < .5: c['_fbp'] = f'fb.1.17660{R.randint(10**7,10**8)}.{R.randint(10**17,10**18)}'
    if R.random() < .4: c['sbjs_current'] = up.quote('typ=organic|||src=google|||mdm=organic|||cmp=(none)|||cnt=(none)|||trm=(none)|||id=(none)|||plt=(none)|||fmt=(none)|||tct=(none)')
    if R.random() < .3: c['cookieyes-consent'] = 'consentid:'+tok(32)+',consent:yes,action:no,necessary:yes,functional:yes,analytics:yes,performance:yes,advertisement:yes'
    if R.random() < .3: c['OptanonConsent'] = 'isGpcEnabled=0&datestamp=Sun+Dec+27+2026+10%3A12%3A44+GMT%2B0700+(Western+Indonesia+Time)&version=202405.1.0&browserGpcFlag=0&groups=C0001%3A1%2CC0002%3A1&geolocation=ID%3BJK'
    if app_clarity and R.random() < .2: c['_clck'] = tok(6).lower()+'|2|g25|0|2187'
    if R.random() < .2: c['PHPSESSID'] = tok(26).lower().replace('-','a').replace('_','b')
    return c

class Forms(HTMLParser):
    def __init__(s): super().__init__(convert_charrefs=True); s.forms=[]; s.f=None; s.ta=None; s.sel=None; s.links=[]; s.assets=[]
    def handle_starttag(s, t, a):
        a = dict(a)
        if t == 'form': s.f = {'action': a.get('action') or '', 'method': (a.get('method') or 'get').lower(), 'id': a.get('id'), 'enc': a.get('enctype'), 'fields': [], 'submit': []}; s.forms.append(s.f)
        elif t == 'a' and a.get('href'): s.links.append(a['href'])
        elif t == 'script' and a.get('src'): s.assets.append(a['src'])
        elif t == 'link' and a.get('rel') == 'stylesheet': s.assets.append(a.get('href',''))
        elif t == 'img' and a.get('src','').startswith('http'): s.assets.append(a['src'])
        if s.f is None: return
        if t == 'input' and a.get('name'):
            ty = (a.get('type') or 'text').lower()
            if ty in ('checkbox','radio') and 'checked' not in a: return
            if ty in ('submit','button','image'): s.f['submit'].append((a['name'], a.get('value') or '')); return
            if ty == 'file': return
            s.f['fields'].append([a['name'], a.get('value') or '', ty])
        elif t == 'textarea' and a.get('name'): s.ta = [a['name'], '', 'textarea']; s.f['fields'].append(s.ta)
        elif t == 'select' and a.get('name'): s.sel = [a['name'], None, 'select']; s.f['fields'].append(s.sel)
        elif t == 'option' and s.sel is not None and ('selected' in a or s.sel[1] is None): s.sel[1] = a.get('value') or ''
    def handle_endtag(s, t):
        if t == 'form': s.f = None
        elif t == 'textarea': s.ta = None
        elif t == 'select': s.sel = None
    def handle_data(s, d):
        if s.ta is not None: s.ta[1] += d

class Browser:
    def __init__(s, ua=None, xff=None):
        s.s = requests.Session(); s.ua = ua or R.choice(UAS); s.xff = xff or f'{R.choice([36,103,114,125,180,182])}.{R.randint(1,250)}.{R.randint(1,250)}.{R.randint(1,250)}'
        for k, v in cookies().items(): s.s.cookies.set(k, v)
        s.last = None
    def hdr(s, kind, ref):
        h = {'User-Agent': s.ua, 'Accept-Encoding': 'gzip, deflate, br, zstd', 'Accept-Language': R.choice(['id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7','en-US,en;q=0.9','id,en;q=0.5']), 'X-Forwarded-For': s.xff, 'X-Real-IP': s.xff, 'X-Forwarded-Proto': 'https'}
        h['Accept'] = {'doc': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7', 'asset': '*/*', 'xhr': 'application/json, text/javascript, */*; q=0.01', 'rest': 'application/json, */*;q=0.1'}[kind]
        if 'Chrome' in s.ua: h['sec-ch-ua'] = '"Chromium";v="143", "Not)A;Brand";v="24", "Google Chrome";v="143"'; h['sec-ch-ua-mobile'] = '?0'; h['sec-ch-ua-platform'] = '"Windows"'
        h['Sec-Fetch-Site'] = 'same-origin'; h['Sec-Fetch-Mode'] = 'navigate' if kind == 'doc' else 'cors'
        if kind == 'doc': h['Upgrade-Insecure-Requests'] = '1'
        if kind == 'xhr': h['X-Requested-With'] = 'XMLHttpRequest'
        if ref: h['Referer'] = ref
        return h
    def go(s, method, url, kind='doc', ref=0, **kw):
        if url.startswith('/'): url = BASE + url
        h = s.hdr(kind, s.last if ref == 0 else ref); h.update(kw.pop('headers', {}))
        try: r = s.s.request(method, url, headers=h, timeout=60, **kw)
        except Exception as e: print('ERR', method, url[:100], str(e)[:80]); return None
        if kind == 'doc' and r.status_code == 200: s.last = r.url
        return r
    def get(s, url, kind='doc', **kw): return s.go('GET', url, kind, **kw)
    def page(s, url, **kw):
        r = s.get(url, **kw); p = Forms()
        if r is not None and 'html' in r.headers.get('content-type',''):
            try: p.feed(r.text)
            except Exception: pass
        return r, p
seen = set()
def assets(b, p, n=8):
    for a in p.assets:
        a = up.urljoin(BASE, a)
        if a.startswith(BASE) and a not in seen and n > 0: seen.add(a); n -= 1; b.get(a, 'asset')

def esc(s): return html.escape(s, quote=False)
def md2blocks(m):
    out = []
    for part in re.split(r'(```.*?```)', m, flags=re.S):
        if part.startswith('```'):
            out.append('<!-- wp:code -->\n<pre class="wp-block-code"><code>'+esc(re.sub(r'^```\w*\n?|```$', '', part))+'</code></pre>\n<!-- /wp:code -->'); continue
        for para in re.split(r'\n\n+', part):
            para = para.strip()
            if not para: continue
            h = re.match(r'(#+) (.*)', para)
            t = lambda x: re.sub(r'\[([^\]]+)\]\(([^)]+)\)', lambda k: f'<a href="{html.escape(k[2])}" target="_blank" rel="noreferrer noopener">{k[1]}</a>', re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', re.sub(r'`([^`]+)`', r'<code>\1</code>', esc(x)))).replace('\n', '<br>')
            if h: out.append(f'<!-- wp:heading {{"level":{min(6,len(h[1])+1)}}} -->\n<h{min(6,len(h[1])+1)} class="wp-block-heading">{t(h[2])}</h{min(6,len(h[1])+1)}>\n<!-- /wp:heading -->')
            elif para.startswith('- '): out.append('<!-- wp:list -->\n<ul class="wp-block-list">'+''.join(f'<!-- wp:list-item -->\n<li>{t(x[2:])}</li>\n<!-- /wp:list-item -->' for x in para.split('\n') if x.startswith('- '))+'</ul>\n<!-- /wp:list -->')
            else: out.append(f'<!-- wp:paragraph -->\n<p>{t(para)}</p>\n<!-- /wp:paragraph -->')
    if R.random() < .3: out.append('<!-- wp:html -->\n<iframe width="560" height="315" src="https://www.youtube.com/embed/'+tok(11)+'" title="YouTube video player" frameborder="0" allow="accelerometer; autoplay; clipboard-write" allowfullscreen></iframe>\n<!-- /wp:html -->')
    if R.random() < .25: out.append('<!-- wp:image {"id":%d,"sizeSlug":"large","linkDestination":"none"} -->\n<figure class="wp-block-image size-large"><img src="%s/wp-content/uploads/2026/12/foto-%d.jpg" alt="%s" class="wp-image-%d"/></figure>\n<!-- /wp:image -->' % (R.randint(5,99), BASE, R.randint(1,99), html.escape(R.choice(TITLES)), R.randint(5,99)))
    return '\n\n'.join(out)
def wpblocks():
    if W != 'a': return []
    t = open(H+'wordpress/theme-test-data/64-block-test-data.xml', encoding='utf-8').read()
    return [c for c in re.findall(r'<content:encoded><!\[CDATA\[(.*?)\]\]></content:encoded>', t, re.S) if 100 < len(c) < 60000]
WPB = wpblocks()

def login(user, pw):
    b = Browser(ua=UAS[0] if 'Chrome' in UAS[0] else UAS[1]); b.page('/wp-login.php?redirect_to='+up.quote(BASE+'/wp-admin/', safe='')+'&reauth=1')
    r = b.go('POST', '/wp-login.php', data={'log': user, 'pwd': pw, 'rememberme': 'forever', 'wp-submit': 'Log In', 'redirect_to': BASE+'/wp-admin/', 'testcookie': '1'})
    assert r is not None and 'wp-admin' in r.url, r and r.url
    r2 = b.get('/wp-admin/post-new.php'); m = re.search(r'createNonceMiddleware\(\s*"(\w+)"', r2.text) or re.search(r'"nonce":"(\w+)","root"|wpApiSettings = \{[^}]*"nonce":"(\w+)"', r2.text)
    b.nonce = m and next(x for x in m.groups() if x); 
    if not b.nonce:
        b.nonce = b.get('/wp-admin/admin-ajax.php?action=rest-nonce', 'xhr').text.strip()
    print(user, 'nonce', b.nonce); return b
def rest(b, method, path, body=None):
    h = {'X-WP-Nonce': b.nonce}
    if method in ('PUT','PATCH','DELETE'): h['X-HTTP-Method-Override'] = method; method = 'POST'
    kw = {}
    if body is not None: kw['data'] = json.dumps(body, ensure_ascii=False).encode(); h['Content-Type'] = 'application/json'
    return b.go(method, '/wp-json'+path+('&' if '?' in path else '?')+'_locale=user', 'rest', headers=h, **kw)
POSTS = []
def gutenberg(b, content, title, i):
    r = b.page(f'/wp-admin/post-new.php')
    r = rest(b, 'POST', '/wp/v2/posts', {'title': title, 'content': content, 'status': 'draft'})
    if r is None or r.status_code != 201: print('post', r and r.status_code); return
    pid = r.json()['id']
    for _ in range(2): rest(b, 'POST', f'/wp/v2/posts/{pid}/autosaves', {'id': pid, 'title': title, 'content': content[:len(content)//2], 'excerpt': ''})
    ex = R.choice(SENT)
    r = rest(b, 'PUT', f'/wp/v2/posts/{pid}', {'id': pid, 'status': 'publish', 'title': title, 'content': content, 'excerpt': ex, 'tags': [], 'categories': [1], 'meta': {'footnotes': ''}, 'slug': re.sub(r'[^a-z0-9]+', '-', title.lower()).strip('-')[:60]})
    if r is not None and r.status_code == 200: POSTS.append((pid, r.json()['link']))
    b.go('POST', '/wp-admin/admin-ajax.php', 'xhr', data={'data[wp-refresh-post-lock][post_id]': pid, 'data[wp-refresh-post-lock][lock]': '1766:1', 'interval': 10, '_nonce': tok(10), 'action': 'heartbeat', 'screen_id': 'post', 'has_focus': 'true'})
    rest(b, 'GET', f'/wp/v2/posts/{pid}?context=edit'); rest(b, 'GET', '/wp/v2/tags?per_page=20&orderby=count&order=desc&_fields=id%2Cname%2Ccount&search='+up.quote(title.split()[0])+'&context=view')
def submit(b, f, over=None, ref=None):
    d = []; over = dict(over or {})
    for n, v, ty in f['fields']:
        if n in over: v = over.pop(n)
        d.append((n, v if v is not None else ''))
    d += list(over.items())
    if f['submit'] and f['submit'][0][0] not in dict(d): d.append(f['submit'][0])
    act = up.urljoin(b.last or BASE, f['action'] or (b.last or BASE))
    if not act.startswith(BASE): return
    if f['method'] == 'get': return b.go('GET', act.split('?')[0]+'?'+up.urlencode(d))
    if f['enc'] and 'multipart' in f['enc']: return b.go('POST', act, files=[(k, (None, v)) for k, v in d], headers={'Origin': BASE})
    return b.go('POST', act, data=d, headers={'Origin': BASE})

PNG = bytes.fromhex('89504e470d0a1a0a0000000d4948445200000001000000010806000000' '1f15c4890000000d49444154789c6360f8cfc0000003010100c9fe92ef0000000049454e44ae426082')
def admin(user, pw, n):
    b = login(user, pw)
    for i in range(n):
        m = R.choice(MD); c = md2blocks(m)
        if WPB and i % 4 == 0: c = WPB[(i//4) % len(WPB)]
        gutenberg(b, c, R.choice(TITLES)[:120], i)
    for k in range(12):   # media
        name = R.choice(['foto liburan (1).png','IMG_20261224_101112.png',"ibu's cake.png",'screenshot & logo.png','menu-harga 50%.png','struktur.svg.png'])
        data = PNG + bytes(R.randint(0,255) for _ in range(R.choice([200, 3000, 40000])))
        b.go('POST', '/wp-admin/async-upload.php', 'xhr', files={'name': (None, name), 'action': (None, 'upload-attachment'), '_wpnonce': (None, tok(10)), 'async-upload': (name, data, 'image/png')})
        b.go('POST', '/wp-json/wp/v2/media?_locale=user', 'rest', headers={'X-WP-Nonce': b.nonce}, files={'file': (name, data, 'image/png'), 'title': (None, name[:-4])})
    b.go('POST', '/wp-admin/admin-ajax.php', 'xhr', data={'action': 'query-attachments', 'post_id': 0, 'query[orderby]': 'date', 'query[order]': 'DESC', 'query[posts_per_page]': 80, 'query[paged]': 1})
    q = ['/wp-admin/']; done = set(); cnt = 0
    skip = re.compile(r'logout|action=(delete|trash|deactivate|spam|untrash|activate|install|upgrade)|customize\.php|update-core|plugin-install|theme-install|export\.php\?download|post_format|/wp-content/|&_wpnonce|delete')
    lim = 170 if user == 'admin' else 70
    forms_done = set()
    while q and cnt < lim:
        u = q.pop(R.randrange(min(len(q), 25)))
        r, p = b.page(u); cnt += 1; assets(b, p, 6)
        for l in p.links:
            l = up.urljoin(b.last or BASE, l).split('#')[0]
            k = re.sub(r'\d+', 'N', l)
            if l.startswith(BASE+'/wp-admin') and k not in done and not skip.search(l): done.add(k); q.append(l)
        for f in p.forms:
            sig = (f['action'].split('?')[0], f['id'], tuple(sorted({x[0] for x in f['fields']}))[:8])
            if sig in forms_done or f['method'] == 'get' and not f['fields']: continue
            forms_done.add(sig); names = {x[0] for x in f['fields']}; over = {}
            if 'blogname' in names: over = {'blogname': "Dapur Ibu & Kids' Corner", 'blogdescription': R.choice(SENT)[:120]}
            if 'tag-name' in names: over = {'tag-name': R.choice(TITLES)[:50], 'description': R.choice(SENT)}
            if 'content' in names and 'post_ID' in names: over = {'content': R.choice(WPB) if WPB and R.random()<.4 else '<p>'+esc(R.choice(MD))+'</p>', 'post_title': R.choice(TITLES)[:90], 'publish': 'Publish'}
            if 's' in names: over['s'] = R.choice(SEARCH)
            if 'description' in names and 'user_id' in names: over = {'description': R.choice(SENT), 'url': 'https://example.com/?a=1&b=2'}
            if 'newcontent' in names: pass
            if 'action' in names and any(x[0]=='action' and x[1] in ('-1','reset','resetall','logged_in') for x in f['fields']) and 's' not in names: continue
            submit(b, f, over)
    # theme file editor (php source in body)
    r, p = b.page('/wp-admin/theme-editor.php?file=functions.php')
    for f in p.forms:
        if any(x[0]=='newcontent' for x in f['fields']):
            d = {x[0]: x[1] for x in f['fields']}; d['action'] = 'edit-theme-plugin-file'; b.go('POST', '/wp-admin/admin-ajax.php', 'xhr', data=d)
    # quick edit, comment reply, menus, customizer changeset
    for pid, link in POSTS[:15]:
        b.go('POST', '/wp-admin/admin-ajax.php', 'xhr', data={'post_title': R.choice(TITLES)[:80], 'post_name': 'slug-%d' % pid, 'mm': '12', 'jj': '27', 'aa': '2026', 'hh': '10', 'mn': '11', 'ss': '00', 'post_author': 1, 'post_password': '', 'post_category[]': [0, 1], 'tax_input[post_tag]': 'tips, a&b, '+R.choice(SEARCH), 'comment_status': 'open', '_status': 'publish', 'post_format': '0', '_inline_edit': tok(10), 'post_view': 'list', 'screen': 'edit-post', 'action': 'inline-save', 'post_type': 'post', 'post_ID': pid, 'edit_date': 'true', 'post_status': 'all'})
        b.go('POST', '/wp-admin/admin-ajax.php', 'xhr', data={'content': '<p>'+R.choice(SENT)+'</p>', 'action': 'replyto-comment', 'comment_ID': 1, 'comment_post_ID': pid, 'status': '', 'position': -1, 'checkbox': 1, 'mode': 'detail', '_ajax_nonce-replyto-comment': tok(10), '_wp_unfiltered_html_comment': tok(10)})
        b.go('POST', '/wp-admin/admin-ajax.php', 'xhr', data={'wp_customize': 'on', 'customize_theme': 'twentytwentyfive', 'nonce': tok(10), 'customize_changeset_uuid': '8f14e45f-ceea-467f-a0e6-1c4b7e4b6c01', 'customize_autosaved': 'on', 'customized': json.dumps({'custom_css[twentytwentyfive]': '.site-title a:hover > span { color: #c00; }\n@media (max-width: 600px) { .menu { display:none !important; } }', 'blogdescription': R.choice(SENT), 'nav_menu_item[-%d]' % R.randint(1,999): {'object_id': 0, 'title': "Promo & Diskon", 'url': 'https://example.com/promo?x=1&y=2', 'type': 'custom'}}), 'action': 'customize_save'})
        b.go('POST', '/wp-admin/admin-ajax.php', 'xhr', data={'action': 'wp-link-ajax', 'page': 1, 'search': R.choice(SEARCH), '_ajax_linking_nonce': tok(10)})
    for path in ['/wp/v2/types?context=view','/wp/v2/taxonomies?context=view','/wp/v2/users/me','/wp/v2/block-patterns/patterns','/wp/v2/block-types?context=edit','/wp/v2/settings','/wp/v2/media?context=edit&per_page=40&orderby=date','/wp/v2/search?search='+up.quote(R.choice(SEARCH))+'&per_page=20&type=post','/wp/v2/templates?context=edit&per_page=-1','/wp/v2/global-styles/themes/twentytwentyfive','/oembed/1.0/proxy?url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3DdQw4w9WgXcQ%26t%3D10s','/wp-block-editor/v1/url-details?url=https%3A%2F%2Fexample.com%2F%3Fq%3Da%2526b','/wp/v2/pages?context=edit&per_page=100&_fields=id%2Clink%2Ctitle','/wp-site-health/v1/tests/background-updates','/wp/v2/comments?per_page=50&context=edit&status=all']: rest(b, 'GET', path)
    rest(b, 'POST', '/batch/v1', {'validation': 'require-all-validate', 'requests': [{'path': '/wp/v2/menu-items', 'body': {'title': 'Tips & Trik', 'url': 'https://example.com/?s=a+b', 'type': 'custom'}, 'method': 'POST'}]})
    rest(b, 'POST', '/wp/v2/pages', {'title': 'Tentang <em>Kami</em>', 'content': md2blocks(R.choice(MD)), 'status': 'publish'})

def visitor(k):
    b = Browser(); r, p = b.page('/'+track(), ref=referer()); assets(b, p, 5)
    for _ in range(R.randint(2, 7)):
        c = R.random()
        if c < .35 and POSTS:
            pid, link = R.choice(POSTS); r, p = b.page(link+track(), ref=R.choice([0, referer()])); assets(b, p, 4)
            if R.random() < .4:
                for f in p.forms:
                    if f['id'] == 'commentform':
                        b.go('POST', '/wp-comments-post.php', data={**{x[0]: x[1] for x in f['fields']}, 'comment': ' '.join(R.sample(SENT, R.randint(1,3))) if R.random()<.7 else R.choice(SEARCH)+' ya min?', 'author': R.choice(["Budi", "Siti Nur'aini", "Jean-Luc O'Neil", "Tim & Co", "Andi <andi>", "ʻAliya"]), 'email': 'user%d@example.com' % k, 'url': R.choice(['', 'https://example.com/~andi/?p=1']), 'wp-comment-cookies-consent': 'yes'}, headers={'Origin': BASE})
        elif c < .65: b.page('/?s='+R.choice([up.quote_plus, up.quote])(R.choice(SEARCH) if R.random()<.6 else ' '.join(R.choice(SENT).split()[:5])))
        elif c < .75: b.page(R.choice(['/category/uncategorized/', '/2026/12/', '/feed/', '/comments/feed/', '/page/2/', '/wp-sitemap.xml', '/robots.txt', '/author/admin/', '/?p=1', '/favicon.ico', '/?cat=1&paged=2', '/wp-login.php?action=lostpassword', '/xmlrpc.php?rsd']))
        elif c < .85: b.get(R.choice(['/wp-json/wp/v2/posts?per_page=10&_embed=wp%3Afeaturedmedia%2Cwp%3Aterm&orderby=date&order=desc', '/wp-json/wp/v2/posts?search='+up.quote(R.choice(SEARCH)), '/wp-json/oembed/1.0/embed?url='+up.quote(BASE+'/?p=1', safe='')+'&format=xml', '/wp-json/', '/wp-json/wp/v2/categories?_fields[]=id&_fields[]=name', '/wp-json/wp/v2/comments?post=1']), 'rest')
        elif c < .92: b.go('POST', '/wp-login.php', data={'log': R.choice(["budi", "siti.nur'aini@example.com", 'admin']), 'pwd': R.choice(["s3cr3t'; pass", 'P@$$w0rd!#', 'a"b<c>d&e', 'kucing|anjing', '1=1 lupa', 'Tr0ub4dor&3', 'correct horse battery staple']), 'wp-submit': 'Log In', 'redirect_to': BASE+'/wp-admin/', 'testcookie': 1})
        else: b.go('POST', '/wp-login.php?action=register', data={'user_login': 'user%d' % R.randint(1,99999), 'user_email': 'u%d+wp@example.com' % k, 'redirect_to': '', 'wp-submit': 'Register'})

def plugins_b():
    b = login('admin', PW)
    r, p = b.page('/wp-admin/plugins.php')
    for l in p.links:
        if 'action=activate' in l and ('classic-editor' in l or 'contact-form-7' in l): b.page(up.urljoin(BASE+'/wp-admin/', l))
    r, p = b.page('/wp-admin/admin.php?page=wpcf7-new')
    for f in p.forms:
        if any(x[0].startswith('wpcf7-form') for x in f['fields']):
            submit(b, f, {'post_title': 'Kontak & Penawaran'})
    r, p = b.page('/wp-admin/admin.php?page=wpcf7'); m = re.search(r'post=(\d+)&(?:amp;)?action=edit', r.text); cid = m and m[1]
    r = rest(b, 'POST', '/wp/v2/pages', {'title': 'Kontak', 'content': '<!-- wp:shortcode -->\n[contact-form-7 id="%s" title="Kontak"]\n<!-- /wp:shortcode -->' % cid, 'status': 'publish'})
    print('cf7', cid, r and r.status_code)
    # classic editor posts
    for _ in range(25):
        r, p = b.page('/wp-admin/post-new.php?classic-editor')
        for f in p.forms:
            if f['id'] == 'post':
                submit(b, f, {'post_title': R.choice(TITLES)[:80], 'content': re.sub(r'<!--.*?-->\n?', '', md2blocks(R.choice(MD))), 'publish': 'Publish', 'post_status': 'publish'})
    v = [Browser() for _ in range(10)]
    for _ in range(60):
        x = R.choice(v); x.last = BASE+'/kontak/'
        x.go('POST', f'/wp-json/contact-form-7/v1/contact-forms/{cid}/feedback', 'rest', files=[(k, (None, val)) for k, val in {'_wpcf7': cid, '_wpcf7_version': '6.1', '_wpcf7_locale': 'id_ID', '_wpcf7_unit_tag': f'wpcf7-f{cid}-p9-o1', '_wpcf7_container_post': '9', '_wpcf7_posted_data_hash': '', 'your-name': R.choice(["Rina D'Costa", 'Agus', 'PT Maju & Jaya']), 'your-email': 'rina@example.com', 'your-subject': R.choice(SEARCH), 'your-message': '\n'.join(R.sample(SENT, 3))}.items()])

if __name__ == '__main__':
    t = time.time()
    if W == 'b': plugins_b()
    N = 45
    with ThreadPoolExecutor(3) as ex:
        fs = [ex.submit(admin, 'admin', PW, N), ex.submit(admin, 'editor', PW, N)]
        for f in fs:
            try: f.result()
            except Exception as e: import traceback; traceback.print_exc()
    print('admin done', time.time()-t, len(POSTS))
    with ThreadPoolExecutor(8) as ex: list(ex.map(visitor, range(260)))
    print('done', time.time()-t)
