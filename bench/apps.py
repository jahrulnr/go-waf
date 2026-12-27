import sys, base64
app = sys.argv[1]; sys.argv = ['x', 'b']
exec(open(__import__('os').path.dirname(__import__('os').path.abspath(__file__))+'/wp.py').read().split("if __name__ ==")[0])
app_clarity = False
PORT = {'drp': 9103, 'git': 9104, 'pma': 9105}[app]; BASE = f'http://127.0.0.1:{PORT}'; R = random.Random(PORT)
def crawl(b, start, lim, skip, over):
    q = [start]; done = set(); fd = set(); n = 0
    while q and n < lim:
        u = q.pop(R.randrange(min(len(q), 20))); r, p = b.page(u); n += 1; assets(b, p, 5)
        for l in p.links:
            l = up.urljoin(b.last or BASE, l).split('#')[0]; k = re.sub(r'\d+|token=[^&]+', 'N', l)
            if l.startswith(BASE) and k not in done and not skip.search(l): done.add(k); q.append(l)
        for f in p.forms:
            sig = (f['action'].split('?')[0], tuple(sorted({x[0] for x in f['fields']}))[:10])
            if sig in fd or re.search('delete|uninstall|logout|cancel', f['action']): continue
            fd.add(sig); submit(b, f, over(f, {x[0]: x for x in f['fields']}))
def visitors(paths, n):
    def v(k):
        b = Browser()
        for _ in range(R.randint(2, 5)): b.page(R.choice(paths)().replace('BASE', BASE), ref=referer())
    with ThreadPoolExecutor(6) as ex: list(ex.map(v, range(n)))
if app == 'drp':
    b = Browser(ua=UAS[0]); r, p = b.page('/user/login'); print(r.status_code)
    for f in p.forms:
        if any(x[0] == 'pass' for x in f['fields']) or f['id'] == 'user-login-form': submit(b, f, {'name': 'admin', 'pass': PW})
    print(b.last)
    for i in range(40):
        r, p = b.page('/node/add/article' if i % 2 else '/node/add/page')
        for f in p.forms:
            if any(x[0] == 'title[0][value]' for x in f['fields']):
                submit(b, f, {'title[0][value]': R.choice(TITLES)[:90], 'body[0][value]': re.sub(r'<!--.*?-->\n?', '', md2blocks(R.choice(MD))), 'body[0][format]': 'full_html', 'body[0][summary]': R.choice(SENT)})
    crawl(b, '/admin', 160, re.compile(r'logout|delete|uninstall|/admin/modules|update|batch|flush|run-cron|theme/(un)?install'), lambda f, n: {**({'keys': R.choice(SEARCH)} if 'keys' in n else {}), **({'site_name': "Toko Bu Ani & Co", 'site_slogan': R.choice(SENT)[:100]} if 'site_name' in n else {})})
    visitors([lambda: '/', lambda: f'/node/{R.randint(1,40)}'+track(), lambda: '/search/node?keys='+up.quote_plus(R.choice(SEARCH)), lambda: '/search/node?keys='+up.quote(' '.join(R.choice(SENT).split()[:6])), lambda: '/rss.xml', lambda: '/user/password', lambda: '/taxonomy/term/1?page=%2C1'], 90)
elif app == 'git':
    A = {'Authorization': 'Basic '+base64.b64encode(("admin:"+PW).encode()).decode()}; b = Browser(ua=UAS[0])
    def api(m, p, d=None): return b.go(m, '/api/v1'+p, 'rest', headers={**A, 'Content-Type': 'application/json'}, **({'data': json.dumps(d).encode()} if d is not None else {}))
    api('POST', '/user/repos', {'name': 'demo', 'description': 'Repo demo & catatan', 'private': False, 'auto_init': True})
    import os
    codes = glob.glob(GW+'/internal/**/*.go', recursive=True)+glob.glob(H+'rocklobster-in/contact-form-7/includes/*.php')+[GW+'/Dockerfile', GW+'/.github/workflows/build.yaml']
    for i, c in enumerate(R.sample(codes, 25)): api('POST', '/repos/admin/demo/contents/src/'+os.path.basename(c), {'content': base64.b64encode(open(c,'rb').read()).decode(), 'message': f'add {os.path.basename(c)}: fix `exec` && cleanup', 'branch': 'main'})
    for i in range(40):
        r = api('POST', '/repos/admin/demo/issues', {'title': R.choice(TITLES), 'body': R.choice(MD), 'labels': []})
        api('POST', f'/repos/admin/demo/issues/{i+1}/comments', {'body': R.choice(MD)})
    s = Browser(ua=UAS[0]); r, p = s.page('/user/login')
    for f in p.forms: 
        if any(x[0]=='password' for x in f['fields']) or 'login' in f['action']: submit(s, f, {'user_name': 'admin', 'password': PW})
    for i in range(12): 
        r, p = s.page('/admin/demo/_new/main/')
        for f in p.forms:
            if any(x[0]=='tree_path' for x in f['fields']): submit(s, f, {'tree_path': f'notes/{i}.md', 'content': R.choice(MD), 'commit_choice': 'direct', 'commit_summary': R.choice(TITLES)})
        r, p = s.page('/admin/demo/issues/new')
        for f in p.forms:
            if any(x[0]=='title' for x in f['fields']): submit(s, f, {'title': R.choice(TITLES), 'content': R.choice(MD)})
    crawl(s, '/admin/demo', 120, re.compile(r'logout|delete|/archive/|\.git$|language'), lambda f, n: {'q': R.choice(SEARCH)} if 'q' in n else {})
    visitors([lambda: '/', lambda: f'/admin/demo/issues/{R.randint(1,40)}', lambda: '/explore/repos?q='+up.quote_plus(R.choice(SEARCH)), lambda: '/admin/demo/issues?type=all&state=open&labels=&milestone=0&q='+up.quote_plus(R.choice(SEARCH)), lambda: '/admin/demo/src/branch/main/src', lambda: '/admin/demo/info/refs?service=git-upload-pack', lambda: '/admin/demo/commits/branch/main/search?q='+up.quote_plus(R.choice(SEARCH))+'&all='], 60)
else:
    b = Browser(ua=UAS[0]); r, p = b.page('/index.php?route=/')
    for f in p.forms:
        if any(x[0]=='pma_username' for x in f['fields']): r = submit(b, f, {'pma_username': 'root', 'pma_password': 'lab'})
    t = re.search(r'token["\']?\s*[:=]\s*["\'](\w+)', r.text); t = t[1] if t else 'x'; print('tok', t)
    for sql in ["SELECT * FROM `wp_posts` WHERE 1", "SELECT * FROM `wp_users` ORDER BY `wp_users`.`ID` ASC", "SELECT option_name, LENGTH(option_value) l FROM wp_options WHERE autoload='yes' ORDER BY l DESC LIMIT 20", "UPDATE `wp_options` SET `option_value` = 'https://example.com' WHERE `wp_options`.`option_id` = 1;", "SHOW PROCESSLIST", "DELETE FROM wp_postmeta WHERE meta_key='_edit_lock' AND post_id=0", "SELECT p.ID, p.post_title, COUNT(c.comment_ID) FROM wp_posts p LEFT JOIN wp_comments c ON c.comment_post_ID=p.ID GROUP BY p.ID HAVING COUNT(*)>0"]*3:
        b.go('POST', '/index.php?route=/sql', 'xhr', data={'is_js_confirmed': 0, 'token': t, 'pos': 0, 'goto': 'index.php?route=/database/sql&db=wpa', 'message_to_show': 'Your SQL query has been executed successfully.', 'prev_sql_query': '', 'db': 'wpa', 'table': 'wp_posts', 'sql_query': sql, 'sql_delimiter': ';', 'show_query': 1, 'fk_checks': 0, 'SQL': 'Go', 'ajax_request': 'true', 'ajax_page_request': 'true', '_nocache': '176'+str(R.randint(10**12,10**13)), 'token': t})
    crawl(b, '/index.php?route=/database/structure&db=wpa', 60, re.compile(r'logout|drop|empty|delete|https'), lambda f, n: {})
