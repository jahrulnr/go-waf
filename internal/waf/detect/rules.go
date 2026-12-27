package detect

import "regexp"

// Points follow the severity levels of the OWASP Core Rule Set: 5 critical,
// 4 error, 3 warning, 2 notice. A request is stopped at 5 points, so a rule
// that also fits ordinary text gets less and needs a second opinion.
type rule struct {
	id     string
	group  Group
	points int
	hard   bool
	words  []string // at least one must be in the value before re runs
	re     string
	sql    bool // match the form with comments and odd spacing removed
	zones  zoneSet
	need   string // bytes that must all be in the value
	maxLen int    // longest value this rule reads; 0 is no limit
	tail   int    // read only this many bytes at the end

	rx   *regexp.Regexp
	mask byteSet

	anchored bool // looks at the start or the end of the value
}

type zoneSet uint8

const (
	anyZone  zoneSet = 0
	noText   zoneSet = 1 << iota // not in the User-Agent, which is full of ; and ()
	onlyName                     // only in parameter names
	onlyArgs                     // only in query and body values
	onlyRaw                      // only in bodies that are not split into fields
)

const cmds = `(?:cat|tac|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|ksh|ping|sleep|python[23]?|perl|php|ruby|lua|node|powershell|pwsh|cmd|net|nslookup|dig|host|echo|printf|ifconfig|ipconfig|ip|dir|type|rm|mv|cp|chmod|chown|touch|env|printenv|set|ps|netstat|ss|systeminfo|tasklist|head|tail|more|less|nl|sort|find|grep|awk|sed|tar|telnet|ftp|tftp|ssh|scp|reg|sc|w|who|pwd|hostname|route|arp|tcpdump|certutil|bitsadmin|busybox|exec|eval|expr|timeout|mount|kill|crontab|nmap|gcc|vi|od|xxd|base64|rev|sysctl|usr|bin)`

var ruleDefs = []rule{
	// --- SQL injection
	{id: "sqli-union", need: "u", group: SQLi, points: 5, hard: true, sql: true, words: []string{"union"},
		re: `\bunion\b[ (+]{0,20}(?:(?:all|distinct)[ (+]{1,20})?select\b[ (+]{0,20}(?:[-'"@0-9*(]|null\b|char\b|concat|group_concat|version|user\b|database\b|.{1,300}\bfrom\b|\w{1,30} ?,)`},
	{id: "sqli-time", group: SQLi, points: 4, sql: true, words: []string{"sleep", "benchmark", "delay", "dbms_", "generate_series"},
		re: `(?:\b(?:select|and|or|xor|if|case|when|union|where)\b|\|\||&&|[;,'"(+*/=-]) ?.{0,40}(?:\b(?:pg_)?sleep ?\( ?[-'"0-9.(]|\bbenchmark ?\( ?\d|\bdbms_(?:pipe|lock|utility|session)\b)|\bwaitfor delay ?['"(]|^ ?(?:pg_)?sleep ?\( ?['"]?\d+['"]? ?\) ?(?:$|[-#;,)'"+*/=])`},
	{id: "sqli-error", group: SQLi, points: 5, hard: true, sql: true, words: []string{"extractvalue", "updatexml", "xp_", "sp_executesql", "sp_oacreate", "utl_", "load_file", "outfile", "dumpfile", "sp_password", "ctxsys", "xmltype", "openrowset", "sys_eval", "exp(~"},
		re: `\b(?:extractvalue|updatexml) ?\(|\bxp_(?:cmdshell|dirtree|reg\w+|fileexist|servicecontrol|ntsec\w*)|\bsp_(?:executesql|oacreate|password)\b|\butl_(?:http|inaddr|file|smtp)\b|\bload_file ?\( ?['"(0c]|\binto ?(?:out|dump)file ?['"(]|\bctxsys ?\. ?drithsx|\bxmltype ?\(|\bopenrowset ?\(|\bsys_eval ?\(|\bexp\(~`},
	{id: "sqli-schema", group: SQLi, points: 4, sql: true, words: []string{"information_schema", "sysobjects", "syscolumns", "sqlite_master", "pg_catalog", "pg_shadow", "all_tables", "user_tables", "mysql.user", "sysusers", "msysobjects", "@@", "master..", "v$version"},
		re: `\b(?:information_schema|sysobjects|syscolumns|sqlite_master|pg_catalog|pg_shadow|all_tables|user_tables|sysusers|msysobjects)\b|\bmysql\.user\b|@@(?:version|hostname|datadir|basedir|global|servername|microsoft\w*|new|spid)|\bmaster\.\.|\bv\$version`},
	{id: "sqli-tautology", group: SQLi, points: 4, sql: true, words: []string{" or", " and", " xor", "||", "&&", "'or", "'and", `"or`, `"and`, ")or", ")and", " having", " like", " where", "0or", "1or", "1and", "+or", "+and", "-or", "'^", "'=", "' =", "'-", "'*", "'+", "'|", "'&", "'<", "'%"},
		re: `(?:^|['"\x60)\]0-9%] ?|[ +])(?:or|and|x?or not|\|\||&&|xor|having|where)[ +(!~-]*(?:(?:\d+|true|false|null)[ )]*(?:=|<=?>?|>=?|!=|\blike\b|\brlike\b|\bis\b|\bin\b|\bbetween\b|\bdiv\b)[ (]*['"]?[\w-]|['"\x60][^'"\x60]{0,40}['"\x60][ )]*(?:=|<|>|!|\blike\b|\bin\b|\bis\b|\|)|\w{1,20} ?\(.{0,60}\) ?(?:=|<|>|\blike\b)|exists ?\(|(?:not )?\d+ ?(?:--|#|$|;))|['"][ )]*(?:or|and|\|\||&&|xor)[ (]+['"]?\w{1,20}['"]?[ )]*(?:=|<|>|\blike\b|\bis\b|\bbetween\b|\bin\b ?\()|'(?:=|\^|\*|-|\+|\||&|<|>|%| = ?)(?:'|\d+ ?(?:--|#|$))`},
	{id: "sqli-join", need: "(", group: SQLi, points: 5, sql: true, words: []string{"join"},
		re: `['"\x60)\d] ?(?:(?:cross|inner|natural|(?:left|right|full)(?: outer)?) )?join ?(?:lateral ?)?\( ?select\b`},
	{id: "sqli-stacked", need: ";", group: SQLi, points: 4, sql: true, words: []string{";"},
		re: `; ?(?:drop (?:table|database|user|procedure|column|function)|delete from|insert into|update \w+ set|exec(?:ute)?[ (]+(?:master|immediate|xp|sp|\(?['"@])|declare @|shutdown\b|create (?:table|user|or replace|function|procedure|login)|alter (?:table|user|login)|truncate (?:table )?\w|select .{0,80}(?:from|sleep|\(|@@)|grant \w+ (?:on|to)|begin ?(?:declare|dbms)|if ?\(|waitfor)`},
	{id: "sqli-comment", tail: 32, group: SQLi, points: 3, sql: true, words: []string{"--", "#", "/*", ";%00"},
		re: `(?:['"\x60)] ?|\d ?|\w['"] ?)(?:;? ?-- ?-?|;? ?#|/\*)[^\n]{0,8}$`},
	{id: "sqli-order", group: SQLi, points: 4, sql: true, words: []string{"order by", "group by", "limit", "procedure analyse"},
		re: `\b(?:order|group) by ?\(?\d+[ ,\d)]{0,40}(?:--|#|/\*|;|$|and\b|desc ?(?:--|#)|having)|['")\d] ?\bgroup by .{1,80} having\b|\blimit \d+ ?(?:, ?\d+ ?)?(?:--|#|into\b|union\b|procedure\b)|\bprocedure analyse ?\(`},
	{id: "sqli-func", group: SQLi, points: 3, sql: true, words: []string{"select", "case when", "concat(", "concat (", "char(", "chr(", "ascii(", "substr", "0x", "group_concat", "database()", "current_user", "user()", "version()", "convert(", "cast(", "if(", "make_set", "elt(", "row(", "json_", "count(*)", "iif("},
		re: `\(? ?select .{0,200}\bfrom\b ?[\w(\x60"'\[]|\bselect ?\(|\(select .{0,120}\)|(?:'|"|\d|\)) ?(?:and|or|,|\|\||\+|-|\*) ?\(? ?(?:select|case when|if ?\(|elt ?\(|make_set|row ?\(|iif ?\()|\bcase when .{1,120} then\b.{1,120}\bend\b|\bgroup_concat ?\(|\bchar ?\( ?\d+ ?(?:,|\) ?(?:\+|\|\|))|\bchr ?\( ?\d+ ?\) ?\|\||\b(?:ascii|ord|substr(?:ing)?|mid) ?\( ?.{0,60}\(|\bconcat(?:_ws)? ?\( ?(?:0x|char|\(|'~|database|user|version|@@)|\b(?:database|current_user|system_user|session_user|version|user) ?\( ?\).{0,40}(?:--|#|=|<|>|$)|=0x[0-9a-f]{6,}|\bjson_(?:extract|depth|keys) ?\(`},

	// --- cross-site scripting
	{id: "xss-script", need: "<", group: XSS, points: 5, words: []string{"<script", "</script", "< script", "script>"},
		re: `<[\s/]*script(?:[\s/>\x00-\x20]|$)(?:.{0,40}(?:src|>|\bon)|.*[(\x60=])|</script\s*>\s*<|<script[^>]{0,200}>?[^<]*\(`},
	{id: "xss-handler-tag", need: "<=", group: XSS, points: 5, hard: true, words: []string{"on"},
		re: `<\s*/?[a-z!?][^>]{0,400}?[\s/"'\x60;\x0b\x0c\xa0]on[a-z]{3,30}[\s\x00-\x20/]*=[\s\x00-\x20]*[^\s=]`},
	{id: "xss-handler-attr", need: "=", group: XSS, points: 4, words: []string{"on"},
		re: `(?:["'\x60]|^\s*)[^<>]{0,80}[\s/"'\x60;]on(?:abort|activate|after\w+|animation\w+|auxclick|before\w+|begin|blur|bounce|canplay\w*|change|click|close|contextmenu|copy|cuechange|cut|dblclick|drag\w*|drop|durationchange|end|ended|error|finish|focus\w*|formdata|fullscreen\w*|hashchange|input|invalid|key\w+|load\w*|message|mouse\w+|page\w+|paste|play\w*|pointer\w+|popstate|progress|ratechange|readystatechange|repeat|reset|resize|scroll\w*|search|seek\w+|select\w*|show|start|storage|submit|toggle|touch\w+|transition\w+|unhandledrejection|unload|volumechange|waiting|wheel)\s*=\s*[^\s=]`},
	{id: "xss-uri", need: ":", group: XSS, points: 4, words: []string{"script", "s\tc", "data:", "s\nc", "java", "v\ta", "v\na"},
		re: `(?:^|[=\s"'\x60(<>:/;]|url\()\s*(?:j[\s\x00-\x20]*a[\s\x00-\x20]*v[\s\x00-\x20]*a|v[\s\x00-\x20]*b|l[\s\x00-\x20]*i[\s\x00-\x20]*v[\s\x00-\x20]*e)[\s\x00-\x20]*s[\s\x00-\x20]*c[\s\x00-\x20]*r[\s\x00-\x20]*i[\s\x00-\x20]*p[\s\x00-\x20]*t[\s\x00-\x20]*:[^\s]*[\w\s/%*]*(?:[(\x60=\[]|//|\bconfirm|\balert|\beval|&)|data:\s*(?:text/(?:html|xml|javascript)|image/svg\+xml|application/(?:xhtml|xml|x-javascript|javascript))[^,]{0,60},|data:[^,]{0,40};base64,phn`},
	{id: "xss-tag", need: "<", group: XSS, points: 3, words: []string{"<"},
		re: `<\s*/?(?:iframe|object|embed|applet|svg|math|base|meta|link|style|form|isindex|keygen|frameset|frame|marquee|bgsound|layer|ilayer|import|xss|animate\w*|set|foreignobject|noscript|template|portal|x\s)(?:[\s/>\x00-\x20:]|$)|<\?import|<!\[cdata\[.{0,40}<|<!--.{0,60}(?:-->|--!>).{0,20}<|<(?:img|image|video|audio|input|body|button|details|select|textarea|source|track|a)[\s/][^>]{0,200}(?:=\s*x\b|srcdoc|formaction|xlink:href|autofocus|src\s*=\s*["']?(?:/{0,2}x\b|\d+\b|#))`},
	{id: "xss-js", group: XSS, points: 4, words: []string{"alert", "prompt", "confirm", "document", "window", "eval", "fromcharcode", "settimeout", "setinterval", "constructor", "cookie", "expression", "import(", "fetch(", "xmlhttprequest", "atob(", "innerhtml", "onerror", "location", "globalthis", "self[", "top[", "this[", "behavior", "-moz-binding", "string.raw"},
		re: `\b(?:alert|prompt|confirm|eval|atob|import|print)\s*(?:\(\s*[\w'"\x60/\\(\[$.-]|\(\s*\)|\x60|\.(?:call|apply|bind|valueof)|\?\.\s*\()|[=;\[(,]\s*(?:alert|prompt|confirm)\b|\b(?:document|window|self|top|parent|globalthis|this|frames)\s*(?:\[\s*['"\x60/(\\]|\.\s*(?:cookie|domain|write(?:ln)?|location|body|documentelement|innerhtml|name|eval|alert|onerror|createelement))|\bstring\s*\.\s*(?:fromcharcode|raw)|\bset(?:timeout|interval)\s*\(|\[\s*['"\x60]?constructor|\.constructor\s*[(\[.]|\bexpression\s*\(|\bnew\s+(?:function|image|xmlhttprequest)\b|\bfetch\s*\(\s*['"\x60/]|\.innerhtml\s*=|\blocation\s*(?:=|\.\s*(?:href|hash|assign|replace))\s*[=('"\x60]?|\bonerror\s*=|behavior\s*:\s*url|-moz-binding`},
	{id: "xss-break", group: XSS, points: 3, words: []string{`">`, `'>`, `"/>`, `'/>`, "`>", `" >`, `' >`},
		re: `^[^<]{0,80}["'\x60]\s*/?>\s*(?:<|["']|$)`},

	// --- command injection
	{id: "cmd-chain", group: Command, points: 4, zones: noText, words: []string{";", "|", "&", "$(", "<(", ">("},
		re: "(?:[;|&]|\\$\\(+|[<>]\\()\\s*(?:[\"'\\\\({]\\s*)*(?:/(?:usr/)?s?bin/|/[a-z?*/]+/)?" + cmds + "(?:\\.exe)?(?:\\s+(?:[-/\\\\.~$%\"'&|>*<]|\\d|[a-z0-9]+\\s*(?:[;|&`)>/.]|$)|/etc)|\\s*(?:$|[;|&`)}<>\\n#]))"},
	// Backticks and line breaks run commands too, but in a longer text they
	// are formatting.
	{id: "cmd-inline", group: Command, points: 4, zones: noText, maxLen: 200, words: []string{"`", "\n", "\r"},
		re: "[`\\n\\r]\\s*(?:[\"'\\\\({]\\s*)*(?:/(?:usr/)?s?bin/|/[a-z?*/]+/)?" + cmds + "(?:\\.exe)?(?:\\s+(?:[-/\\\\.~$%\"'&|>*<]|\\d|[a-z0-9]+\\s*(?:[;|&`)>/.]|$)|/etc)|\\s*(?:$|[;|&`)}<>\\n#]))"},
	{id: "cmd-shell", group: Command, points: 5, hard: true, words: []string{"/bin/", "/dev/tcp", "/dev/udp", "ifs", "powershell", "cmd.exe", "cmd /c", "cmd/c", "mkfifo", "/dev/null", "bash -", "sh -c", "sh -i"},
		re: `(?:^|[\s;|&\x60$(<>"'=\\])/(?:usr/)?(?:local/)?s?bin/(?:(?:ba|da|z|c|k|a|tc)?sh|cat|id|ls|nc|wget|curl|uname|perl|python\d?|sleep|ping|rm|ps|whoami|echo)\b|/dev/(?:tcp|udp)/[\w.$]|\$\{?ifs\b|\bpowershell(?:\.exe)?\s.{0,60}(?:-(?:e|enc|encodedcommand|nop|w|c|command|exec\w*)\b|iex|download|invoke)|\bcmd(?:\.exe)?\s*/[ck]\b|\bmkfifo\s+/|[;|&]\s*[^;|&]{1,80}>\s*/dev/null|\b(?:ba)?sh\s+-[ci]\s*['">&]`},
	// The arguments of a shell in a configuration that is sent as YAML.
	{id: "cmd-args", need: "-c,", group: Command, points: 5, zones: onlyRaw, words: []string{`"-c"`, `'-c'`},
		re: `["']-c["']\s*,\s*["'][^"'\s]`},
	{id: "cmd-obfuscated", group: Command, points: 4, words: []string{"/???", "/e", "/b", "$@", "''", `""`, `\`, "{", "$u", "$'", "/?", "?/", "?t"},
		re: `/[a-z?*\[\]]*\?[a-z?*\[\]]*/[a-z0-9]*[?*][a-z0-9?*]*|(?:^|[\s;|&\x60(])(?:[a-z]{1,8}(?:''|""|\\|\$@|\$\*|\$\{?u\}?))[a-z'"\\$@]{1,12}\s+[-/'"\\.$]|\{(?:cat|ls|ping|curl|wget|nc|echo|id|bash|sh),[^}\s]{1,80}\}|/e(?:''|""|\\|\?|\*)*t(?:''|""|\\|\?|\*)*c(?:''|""|\\)*/(?:p(?:''|""|\\)*a?(?:''|""|\\)*s|s(?:''|""|\\)*h)`},
	{id: "cmd-exec", group: Command, points: 4, words: []string{"wget", "curl", "ping", "nslookup", "netcat", "nc ", "ncat", "chmod", "certutil", "/etc/passwd", "ls -", "uname -", "cat /", "/bin", "net user", "net localgroup", "whoami", "ipconfig", "dir c:", "type c:", "type %"},
		re: `(?:^|[\s;|&\x60("'=])(?:(?:wget|curl)\s+(?:-\S+\s+)*(?:"|')?(?:https?://|\$|\d+\.\d+|[a-z0-9.-]+\.[a-z]{2,})\S*\s*(?:$|[;|&\x60>-])|(?:n?cat|nc|netcat|telnet)\s+-?[\w.-]+\s+(?:-|\d{2,5}\b|/)|cat\s+/(?:etc|proc|var|home|root)|ls\s+-[a-z]{1,6}\s*(?:$|[/;|&])|uname\s+-[a-z]\s*(?:$|[;|&])|ping\s+-[nci]\s*\d|chmod\s+(?:\+x|[0-7]{3,4})\s+/?\S+\s*[;|&]|certutil\s.*-urlcache|net\s+(?:user|localgroup|view)\b\s*(?:$|[/;|&\w])|(?:dir|type)\s+(?:c:|%\w+%))|^\s*(?:whoami|ipconfig(?:\s+/all)?|ifconfig|uname(?:\s+-a)?|netstat(?:\s+-\w+)?|systeminfo|id;|ls\s*-\w+)\s*$`},

	// --- path traversal and file inclusion
	{id: "path-climb", group: Traversal, points: 5, hard: true, words: []string{"../", `..\`, "..;/", ".../", "./.", `.\.`, "..//", "../"},
		re: `(?:\.\.[/\\]+[.\x00]*){2,}|\.\.;/|(?:^|[/\\=:])\.\.[/\\](?:.{0,80}[/\\])?(?:etc|proc|windows|winnt|boot\.ini|win\.ini|wp-config|\.env|\.git|web-inf|passwd|shadow|usr|var/log|home|root|bin)\b|(?:\.{3,}[/\\]+){2,}|(?:\.[/\\]+\.{1,2}[/\\]+){3,}`},
	{id: "path-up", group: Traversal, points: 3, words: []string{"../", `..\`, "/..", `\..`},
		re: `(?:^|[/\\=:&?])\.\.(?:[/\\]|$)`},
	{id: "path-etc", group: Traversal, points: 5, zones: onlyArgs, words: []string{"/etc", "sysprep", "unattend", ".htaccess", "/sources.list"},
		re: `^[\s./\\]*/etc/(?:apt|mailman|x11|sysctl|fuse|ca-cert|bash|ld\.so|inputrc|networks|protocols|rpc|shells|skel|timezone|syslog|rsyslog|modprobe|audit|aliases|anacron|utmp|wtmp|mail|at\.|cups|dhcp|dpkg|grub|initctl|kernel|ldap|lsb|nsswitch|openldap|opt|pacman|pki|polkit|ppp|rancid|rsync|selinux|sasl|stunnel|supervisor|systemd|udev|vim|vmware|wgetrc|xinetd|yum|zsh|\w+\.(?:conf|cfg|cnf|ini|py))[\w./-]*\s*$|\b(?:sysprep\.(?:inf|xml)|unattend(?:ed)?\.(?:xml|txt))\b`},
	{id: "path-files", group: Traversal, points: 5, words: []string{"/etc", `\etc`, "/proc/", "win.ini", "boot.ini", "/.ssh", "id_rsa", "authorized_keys", "system32", "/var/log/", "/.bash_history", "web-inf", "sam", "/usr/local/", "/.htpasswd", "/.aws/", "/root/", "httpd.conf", "nginx.conf", "autoexec.bat", "inetpub", "php.ini", "my.cnf", "/self/", "global.asa", "access.log", "access_log", "error.log", "error_log", "desktop.ini", "/var/run/", "/windows", `\windows`, "/winnt", `\winnt`, "/opt/lampp", "/apache"},
		re: `(?:^|[^\w.-])[/\\]+(?:\.[/\\]+|[/\\])*etc[/\\]+(?:\.[/\\]+)*(?:passwd|shadow|hosts|group|gshadow|issue|motd|mtab|fstab|crontab|resolv\.conf|ssh|ssl|nginx|apache2?|httpd|php\d?|my\.cnf|mysql|security|sudoers|profile|inetd\.conf|\w+-release|init\.d|cron|network|sysconfig|vsftpd|proftpd|ftp\w*|exports|samba|snmp|logrotate|environment|hostname|knockd|lighttpd|phpmyadmin|chrootusers|wu-ftpd|pam|master\.passwd|firewall|redhat|rc|default|services|login|modules|postfix|squid|updatedb|host)|[/\\]+proc[/\\]+(?:self|version|cmdline|net|cpuinfo|meminfo|mounts|\d+|sched_debug|partitions|stat|swaps|filesystems|ioports|interrupts|modules|loadavg|devices|uptime|sys|kallsyms|kcore|cgroups|diskstats|driver|iomem|irq|keys|kmsg|locks|mdstat|slabinfo|vmstat|zoneinfo)|\b(?:win|boot|desktop|system)\.ini\b|autoexec\.bat|[/\\]\.ssh[/\\]|\bid_[rd]sa\b|authorized_keys|(?:windows|winnt)[/\\]+(?:system(?:32)?[/\\]|repair[/\\]|php\.ini|debug[/\\]|panther|temp[/\\]|\w+\.(?:log|ini|txt|exe))|system32[/\\]|\.bash_history|[/\\]web-inf[/\\]|[/\\](?:var|usr|opt|apache\d?|xampp|program files|private|volumes|home|root)[/\\](?:.{0,80}[/\\])?(?:access|error|httpd|mysqld?|php|auth|mail|vsftpd|suexec|ssl)[-_.]?(?:access|error)?[-_.]?(?:log|conf|ini|cnf)\b|[/\\]var[/\\](?:log|run|mail|spool|lib|adm|webmail)[/\\]|[/\\]\.(?:htpasswd|aws|pgpass|netrc|mysql_history|npmrc|dockercfg)\b|[/\\]repair[/\\]sam|config[/\\]sam|[/\\]usr[/\\]local[/\\](?:apache|etc|php|zeus|cpanel)|inetpub[/\\]|global\.asa`},
	{id: "path-drive", group: Traversal, points: 4, zones: onlyArgs, words: []string{`c:\`, "c:/", `d:\`, "d:/"},
		re: `^\W{0,3}[cd]:[/\\]+(?:windows|winnt|xampp|wamp\w*|lampp|php\d*|apache\w*|nginx\S*|logs?|users|documents and settings|program files|inetpub|appserv|boot|sysprep|system volume information|home\d?|wwwroot|mysql|temp)\b`},
	{id: "path-config", group: Traversal, points: 4, zones: onlyArgs, words: []string{"wp-config", ".htaccess", "web.config", "/config", "configuration.php", ".php\x00", "settings.php", "database.php", ".php"},
		re: `(?:[/\\.]|^)(?:wp-config(?:\.php)?|\.htaccess|web\.config|configuration\.php|settings\.php|database\.php)(?:\.(?:bak|old|txt|save)|~)?\s*$|^(?:\.{0,2}[/\\])*[\w./\\-]{0,80}\bwp-(?:config|load|settings)\.php`},
	{id: "path-wrapper", group: Traversal, points: 5, words: []string{"php://", "phar://", "expect://", "zip://", "glob://", "file:/", "gopher://", "dict://", "ldap://", "jar:", "netdoc:", "data://", "ogg://", "zlib:", "sftp://", "tftp://", "convert.base64", "allow_url_include"},
		re: `\b(?:php|phar|expect|zip|glob|gopher|dict|data|ogg|sftp|tftp|ssh2(?:\.\w+)?|rar|compress\.\w+)://|\bzlib:|\bfile:/{1,3}(?:[a-z]:|\w+[/.]|/?\.\.)|\bldaps?://|\bjar:(?:http|file)|\bnetdoc:|convert\.base64-(?:en|de)code|allow_url_include`},
	{id: "path-remote", need: ":/", group: Traversal, points: 4, zones: onlyArgs, words: []string{"http://", "https://", "ftp://", "//"},
		re: `^\s*(?:https?|ftps?)://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/|^\s*(?:https?|ftps?)://[^\s?#]+\.(?:txt|php|phtml|inc|gif|jpg|jpeg)\?+\s*(?:$|\x00)`},

	// --- code, templates and serialized objects
	{id: "code-php-tag", group: Code, points: 5, words: []string{"<?php", "<?=", "<? ", "<%", "[php]"},
		re: `<\?(?:php|=|\s)[^>]{0,400}(?:[(\x60$;]|echo)|<%[=@!]?\s*(?:eval|execute|request|response|runtime|page|java|system|out|\d+\s*\*|[a-z.]+\()|\[/?php\]`},
	{id: "code-php-call", group: Code, points: 4, words: []string{"system", "exec", "passthru", "popen", "proc_open", "assert", "eval", "base64_decode", "file_get_contents", "file_put_contents", "phpinfo", "call_user_func", "create_function", "preg_replace", "fsockopen", "move_uploaded_file", "$_", "globals", "ini_set", "include", "require", "var_dump", "print(", "die(", "md5("},
		re: `\b(?:system|shell_exec|passthru|popen|proc_open|assert|base64_decode|file_get_contents|file_put_contents|call_user_func(?:_array)?|create_function|fsockopen|pfsockopen|move_uploaded_file|pcntl_exec|gzinflate|str_rot13|highlight_file|show_source|readfile|ini_set|var_dump|array_map|array_filter|usort)\s*(?:/\*.*?\*/)?\s*\(\s*[^)\s]|\bphpinfo\s*\(|\bexec\s*\(\s*['"$\x60(@_\w]|\beval\s*\(\s*[$'"_@b]|\$_(?:get|post|request|server|cookie|files|env|session)\s*\[|\$(?:globals|\{?_\w+\}?)\s*[\[(]|(?:^|[;{(@])\s*(?:include|require)(?:_once)?\s*[('"$]|\b(?:print|echo|die|print_r)\s*\(?\s*(?:md5|sha1|system|phpinfo|base64_\w+|\d+\s*[*+-]\s*\d+)\b`},
	{id: "code-template", group: Code, points: 4, words: []string{"{{", "${", "#{", "<%", "*{", "{%", "@(", "[[", "{php", "#set", "{$", "{if"},
		re: `\{\{[^}]{0,200}(?:\d\s*[*+/-]\s*['"]?\d|__\w+__|\|\s*(?:attr|join|safe|map|filter|sort|reduce)|\.\s*(?:constructor|getclass|mro|config|application|environ|execute|popen|system)|\b(?:config|self|request|cycler|lipsum|joiner|namespace|constructor|_self|app|settings|range|dump|include|php|system|cat)\b\s*[.\[(|}]|\$\w+\s*\.|['"]\s*\.\s*\w+\()|[$#*@]\{[^}]{0,200}(?:\d\s*[*+-]\s*\d|\bt\s*\(\s*java|java\.lang|getruntime|processbuilder|\.exec\s*\(|getclass|#\w+\s*=|\bsystem\b|class\.|session\.|application|param\.|new\s+java)|\{%\s*(?:for|if|set|include|import|debug|with|raw|block|extends|macro)\b.{0,200}%\}|@\(\s*\d+\s*[*+-]\s*\d|#set\s*\(\s*\$|\{\s*(?:php|system|\$smarty|if\s+(?:phpinfo|system|readfile|show_source))\b|<#assign|freemarker\.template|\[\[\s*(?:\d+\s*\*|\$\{)`},
	{id: "code-serialized", group: Code, points: 5, words: []string{":serializable", "o:", "c:", "ro0ab", "aced0005", "__import__", "objectinputstream", "!!python", "!!javax", "$type", "csystem", "cposix", "ysoserial", "rmi://"},
		re: `(?:^|[;{:\s"])[oc]:\+?\d+:"[^"]{1,200}":\d+:\{|(?:^|[^a-z0-9])ro0ab[xq]|aced0005|__import__\s*\(|!!python/|!!javax|"\$type"\s*:\s*"system|\bcposix\s+system|\brmi://|<\w{1,20}:serializable\b`},
	{id: "code-java", group: Code, points: 5, words: []string{"java.lang", "processbuilder", "getruntime", "ognl", "class.module", "classloader", "@java", "memberaccess", "xwork", "#context", "scriptengine"},
		re: `java\.lang\.(?:runtime|processbuilder|class|system|string|thread|reflect)|getruntime\s*\(|\bprocessbuilder\s*\(|\bognl\b.{0,40}[.@(]|class\.module\.classloader|#_?memberaccess|xwork\.|#context\s*\[|@java\.|scriptenginemanager`},
	{id: "code-python", group: Code, points: 4, words: []string{"os.system", "subprocess", "__class__", "__globals__", "__builtins__", "os.popen", "child_process", "require('", `require("`, "process.env", "process.main", "__proto__", "file.read", "io.popen"},
		re: `\bos\.(?:system|popen|exec\w*)\s*\(|\bsubprocess\.\w+\s*\(|__(?:class|globals|builtins|subclasses|mro|init)__|child_process|\bprocess\.(?:env|mainmodule|binding)|__proto__|constructor\W{1,4}prototype|\bio\.popen|\brequire\s*\(\s*['"](?:fs|net|http|vm|os)['"]|\bfile\.(?:read|open)\s*\(\s*['"]/`},

	// --- other injections
	{id: "inj-jndi", group: Injection, points: 5, hard: true, words: []string{"${", "jndi", "$%7b"},
		re: `\$\{\s*(?:jndi|\$\{|(?:lower|upper|env|sys|java|date|ctx|main|base64|bundle|k8s|docker|web|sd|marker|log4j|spring|hostname)\s*:|[^}]{0,60}:-)|\bjndi\s*:\s*(?:ldap|rmi|dns|nis|iiop|corba|nds|http|\$)`},
	{id: "inj-shellshock", group: Injection, points: 5, hard: true, words: []string{"()", "( )"},
		re: `^\W{0,3}\(\s*\)\s*\{[^}]{0,200}\}?\s*(?:;|>_\[|<<)`},
	{id: "inj-nosql", group: Injection, points: 4, words: []string{"$ne", "$gt", "$lt", "$regex", "$where", "$nin", "$exists", "$or", "$and", "$in", "$func", "$eq", "$elemmatch", "this.", "$not", "$gte", "db."},
		re: `(?:^|[\[{,"'\s])\$(?:ne|gte?|lte?|regex|where|nin|exists|or|and|in|func|eq|elemmatch|not|expr|function)(?:["'\]]|\s*:|$)|['"]\s*(?:\|\||&&)\s*(?:this\.|['"]?\w{1,10}['"]?\s*==)|['";]\s*return\s+(?:true|this|\d)|\bdb\.\w+\.(?:find|insert|drop|update)\w*\s*\(|this\.\w+\.match\s*\(|\bwhile\s*\(\s*(?:true|1|new)|\bnew date\(\)\s*;`},
	{id: "inj-ldap", group: Injection, points: 4, words: []string{")(", "*)", "(|", "(&", "(!", "|(", "objectclass"},
		re: `\)\s*\(\s*[|&!]\s*\(?|\*\s*\)\s*\(|\(\s*[|&!]\s*\(\s*[\w.-]{1,40}\s*[~<>]?=|\)\s*\(\s*[\w.-]{1,40}\s*[~<>]?=\s*[^)]{0,60}(?:\*|\)|$)|\(\s*objectclass\s*=|^\*\s*[()|&]`},
	{id: "inj-header", group: Injection, points: 5, zones: onlyArgs, words: []string{"\n", "\r", "嘊", "嘍"},
		re: `[\r\n嘊嘍]\s*(?:set-cookie|location|content-(?:type|length|disposition)|http/[12]|x-forwarded-\w+|refresh|link|access-control-\w+)\s*(?::|\.)`},
	{id: "inj-mail", group: Injection, points: 4, zones: onlyArgs, words: []string{"\nbcc", "\ncc", "\nto:", "\nsubject", "\nrcpt", "\ndata", "\nmail from", "\nehlo", "\nv10", "\nquit", " capability", "\nselect", "\nfetch", "logout", "\n."},
		re: `[\r\n]+\s*(?:bcc|cc|to|subject|reply-to|from|mime-version)\s*:\s*\S|[\r\n]+\s*(?:rcpt to|mail from|ehlo|helo|data|quit|rset|vrfy)\b\s*(?::|[\r\n]|$)|[\r\n]+\s*[a-z]\d{1,4}\s+(?:capability|logout|login|select|fetch|list|status|create|examine|delete)\b|["'][\r\n]+\w{1,6}\s+(?:capability|logout|login|select|fetch|list)`},
	{id: "inj-ssi", group: Injection, points: 5, words: []string{"<!--#", "<!-- #", "<esi:", "<!--\t#", "<!--esi"},
		re: `<!--\s*#\s*(?:include|exec|echo|config|set|printenv|fsize|flastmod|if|cmd)|<esi:(?:include|vars|debug|inline|remove|assign)|<!--esi`},
	{id: "inj-xpath", group: Injection, points: 4, words: []string{"count(/", "name(/", "substring(", "child::", "//user", "document(", "string-length("},
		re: `\b(?:count|name|string-length|substring|document|doc)\s*\(\s*/{1,2}(?:child|\*|\w)|child::(?:node|\w+)\s*[(\[]|['"]\s*\]\s*\|?\s*//|\|\s*//\w+\[`},
	// Array sizes that SOAP does not allow or nobody needs. PHP's SOAP reader
	// trusted them for years.
	{id: "soap-array", need: "=", group: XML, points: 5, words: []string{"arraysize", "arraytype"},
		re: `\barraysize\s*=\s*["'](?:\s*["']|[\d\s*]*[^\d\s*"']|(?:\s*\d+\s){7}|[\d\s*]*\d{8})|\barraytype\s*=\s*["'][^"'\[]*(?:\[[\d,\s]*\])*\[(?:[\d,\s]*[^\d,\s\]]|[\d,\s]*\d{8}|(?:[\d\s]*,){7}|[\d,\s]*["'])`},
	{id: "xml-entity", group: XML, points: 5, hard: true, words: []string{"<!entity", "<!doctype", "xi:include", "xinclude", "xsl:", "<!element", "<!attlist", "<?xml-stylesheet"},
		re: `<!(?:entity|element|attlist|notation)\b|<!doctype\s+[^>\[]{0,200}(?:\[|\b(?:system|public)\s+["'](?:file|http|ftp|php|expect|gopher|jar|netdoc|/|\\|\.))|<\w*:?include\b[^>]{0,200}\b(?:href|parse)\s*=|\bxmlns:\w+\s*=\s*["']http://www\.w3\.org/2001/xinclude|<xsl:(?:value-of|include|import|variable|script|copy-of)\b|<\?xml-stylesheet\b`},

	// --- encoding tricks
	{id: "enc-null", group: Protocol, points: 3, words: []string{"%00"}, re: `%00`},
}

// byteSet has one bit per byte value.
type byteSet [4]uint64

func bytesOf(s string) (b byteSet) {
	for i := 0; i < len(s); i++ {
		b[s[i]>>6] |= 1 << (s[i] & 63)
	}
	return
}

func (b *byteSet) has(m *byteSet) bool {
	return m[0]&^b[0] == 0 && m[1]&^b[1] == 0 && m[2]&^b[2] == 0 && m[3]&^b[3] == 0
}

var (
	rules   []rule
	prefix  *matcher
	wideHit = 400 // bytes of context around a word in a long value

	anchor = regexp.MustCompile(`(?:^|[(|])\^|\$(?:[)|]|$)`)
)

// spanStep is how much of a long value a rule reads at once.
const spanStep = 4096

// edge repeats a match in a piece of a long value with a byte of padding where
// the piece was cut, so ^ and $ only fit the real start and end.
func (r *rule) edge(s string, from, to int) bool {
	piece := s[from:to]
	if from > 0 {
		piece = "a" + piece
	}
	if to < len(s) {
		piece += "a"
	}
	return r.rx.MatchString(piece)
}

func init() {
	rules = ruleDefs
	words := map[string][]uint16{}
	for i := range rules {
		rules[i].mask = bytesOf(rules[i].need)
		rules[i].anchored = anchor.MatchString(rules[i].re)
		rules[i].rx = regexp.MustCompile("(?s)" + rules[i].re)
		for _, w := range rules[i].words {
			words[w] = append(words[w], uint16(i))
		}
	}
	prefix = newMatcher(words)
}
