# How the WAF decides

go-waf splits a request into its fields: the path, every query parameter, every form or JSON value, uploaded file names, cookies and headers. Each field is decoded (up to three layers) and gets points for what looks like an attack in it. A field with `WAF_SCORE_THRESHOLD` points (5) stops the request with a 403.

| Points come from | How much |
|---|---|
| Rules for SQL injection, XSS, commands, traversal, PHP and template code, XML, Log4Shell and others | 2 to 5 each |
| [libinjection](https://github.com/corazawaf/libinjection-go) | 3 |
| A small classifier, trained on public attack lists and on ordinary requests | 1 to 5 |
| A value of a kind this field never has, once the field is known | 1 or 2 |
| `sensitive_paths`, `known_webshells`, `scanner_user_agents`, `blocked_words` in `config/keywords.yml` | 5 |

One odd word is therefore not enough, and points of different fields are never added up. The scale is the one of the OWASP Core Rule Set, the split into a trained and a site-specific part follows open-appsec, and exceptions per field are the idea of NAXSI. No code or rules were copied from them.

## Learning

go-waf watches which input is normal for your site and stops blocking it. It learns *exceptions for one field*, for example "SQL words are normal in `body:comment` on `/wp-comments-post.php`".

With `WAF_LEARN=auto` an exception starts by itself when all of this is true:

- at least `WAF_LEARN_MIN_SOURCES` (3) different networks sent it, and at least 5 times. Addresses in the same /24 (IPv4) or /48 (IPv6) are one network
- those clients otherwise use the site normally. Most of their requests raised no suspicion, and a client that sent several unmistakable attacks in the last 7 days does not count
- there are fewer clients without such a history than with one
- at least `WAF_LEARN_MIN_HOURS` (24) lie between the first and the last time

Input that scored 10 or more needs twice the networks, hits and hours.

Even then an exception is limited. It only reaches the score that normal visitors reached. Unmistakable attacks (such as `UNION SELECT ... FROM`) are still stopped in that field, and requests for secret files, webshells, scanners and your `blocked_words` are never excused. So someone who wants to teach the WAF an attack needs several networks and at least a day of normal use, and gains a field that lets odd text through, not a working attack.

`WAF_LEARN=suggest` collects the same evidence and waits for you. `WAF_LEARN=off` learns nothing.

`WAF_TRUSTED_IPS` names the networks of your own staff. Three detections from there are enough for an exception.

### When a visitor was blocked by mistake

The page says `Threat Detected` and `Ref: qfhcc0`. The same reference is in the log.

```bash
go-waf waf list               # what waits for you
go-waf waf approve qfhcc0     # this is normal here
go-waf waf reject qfhcc0      # never excuse this, and undo an exception
go-waf waf reset qfhcc0       # forget it and learn again
go-waf waf status
go-waf waf events             # the last stopped requests
```

Add `--json` for scripts. In a container: `docker exec <name> go-waf waf list`. The command talks to the running go-waf over the socket `WAF_ADMIN_SOCKET`, which only the owner of the process can open. Your approval also covers unmistakable attacks in that field, so look at the shape and the rules first.

### Dashboard

Set `WAF_ADMIN_ADDR=127.0.0.1:9090` and `WAF_ADMIN_TOKEN` (at least 16 characters, for example from `openssl rand -hex 24`), then open that address, over an SSH tunnel for a server: `ssh -L 9090:127.0.0.1:9090 you@server`. It is plain HTTP, so do not open it to the internet without TLS in front. In a container listen on `0.0.0.0:9090` and publish it with `-p 127.0.0.1:9090:9090`.

### What is stored

`WAF_LEARN_FILE` holds addresses, parameter names, counts and shapes like `xxx' or 9=9`. Values that visitors send are never stored or logged, and for fields named like a password or token not even the shape. Client networks are stored as salted hashes; the salt is in the same file, so treat it like a log with addresses. The number of remembered fields and clients is limited, so a scanner cannot fill the memory. Mount the folder `data` to keep it when a container is replaced: `-v ./data:/app/data`.

## WordPress

Authors write HTML and code. For a request with a log-in cookie, the content fields of the editor, the customizer, widgets and menus are not inspected on the addresses that WordPress itself keeps closed without a valid log-in. The cookie alone opens nothing: `admin-post.php`, unknown actions of `admin-ajax.php`, REST routes of plugins and all other addresses are inspected as usual. What remains is a plugin that handles such a field on *every* page before WordPress checks the log-in.

## Limits

- With `WAF_PROTECT_BODY=false`, the default of older versions that stays the default, attacks in forms and JSON are not seen. Switch it on.
- The first `WAF_BODY_LIMIT` bytes (1 MB) of a body are inspected. The rest passes through.
- Responses, WebSocket messages and the contents of uploaded pictures are not inspected.
- A WAF gains time to update. It does not replace updating.

## Trying it on a running site

Set `WAF_MODE=detect` for a few days. Nothing is stopped, the log says `WAF would block`, and learning already works. Then look at `go-waf waf list` and switch to `block`.

## Upgrading from the keyword matcher

- All old settings and your `config/keywords.yml` keep working. The shipped entries of `command_injection` and `path_traversal` (`cmd`, `|`, `exec` and so on) no longer stop anything by themselves, because the rules cover what they were meant for. Entries that you added still do.
- `WAF_ENGINE=legacy` brings the old behaviour back, without learning.
- `X-Forwarded-For` is only believed from private and loopback addresses. **If a CDN such as Cloudflare connects to go-waf directly, add its networks to `TRUSTED_PROXIES`**, or all visitors look like the CDN to the rate limit and to learning. The log warns about it once.
- The cache uses new keys, so it starts empty. The memory driver holds `CACHE_MAX_MB` (64) and drops what was used least recently.

## Settings

| Name | Default | |
|---|---|---|
| `WAF_ENGINE` | `score` | or `legacy` |
| `WAF_MODE` | `block` | or `detect`, which only logs |
| `WAF_SCORE_THRESHOLD` | `5` | higher blocks less |
| `WAF_PROTECT_HEADER` | `true` | headers and cookies |
| `WAF_PROTECT_BODY` | `false` | forms, JSON, XML and uploads |
| `WAF_BODY_LIMIT` | `1048576` | bytes |
| `WAF_LEARN` | `auto` | `suggest` or `off` |
| `WAF_LEARN_FILE` | `data/waf-learn.json` | empty keeps it in memory |
| `WAF_LEARN_MIN_SOURCES` | `3` | networks |
| `WAF_LEARN_MIN_HOURS` | `24` | |
| `WAF_TRUSTED_IPS` | | `203.0.113.7,10.8.0.0/24` |
| `WAF_ADMIN_SOCKET` | `data/waf.sock` | empty switches the command off |
| `WAF_ADMIN_ADDR` | | address of the dashboard |
| `WAF_ADMIN_TOKEN` | | at least 16 characters |
