# Measuring the WAF

`cmd/wafbench` answers two questions: how many ordinary requests are blocked, and how many attacks get through. The results are in [BENCHMARK.md](../BENCHMARK.md#detection).

```bash
go build -o wafbench ./cmd/wafbench
./wafbench run -corpus corpus -set dev            # this version
./wafbench run -corpus corpus -set dev -engine legacy
./wafbench run -corpus corpus -set dev -url 127.0.0.1:8201   # any other WAF, over HTTP
./wafbench explain -corpus corpus -set dev        # which rule was wrong
./wafbench learn -corpus corpus -file dev-legit-gitea -rounds 5
```

Single CVEs, straight from a clone of nuclei-templates:

```bash
./wafbench cve -src /path/to/nuclei-templates -to 124999 -list   # these may be read
./wafbench cve -src /path/to/nuclei-templates -from 125000       # these may not, before they are measured
```

When you write rules for newer CVEs, move the border first: what was measured becomes the part to learn from, and what came out since is the new test. A CVE counts as stopped when one request of its sequence is, or all alternatives of a step. Templates that only read a version are left out.

Run it from the root of the repository, because it reads `config/keywords.yml`.

## Train, dev and test

| Split | Ordinary requests | Attacks | Used for |
|---|---|---|---|
| train | first WordPress, half of the crawled sites | PayloadsAllTheThings, tests of the Core Rule Set | rules and classifier |
| dev | Gitea, a fifth of the sites | gotestwaf community set, nuclei templates that are not for WordPress | finding mistakes, thresholds |
| test | second WordPress with other content, plugins and visitors, Drupal, phpMyAdmin, the other sites, confusing texts | mgm payloads, gotestwaf OWASP set, nuclei templates for WordPress | the numbers in BENCHMARK.md |

Look at single requests of dev, never of test. Payloads that are also in test are removed from train and dev when the corpus is built. The search phrases that the scripts type into Gitea are the same as in the second WordPress; everything else differs.

## Building the corpus

The corpus is not in the repository, because parts of it have licences that do not fit.

1. Clone the sources below into one folder as `owner/repo`, in lower case.
2. Start throwaway copies of WordPress (twice), Drupal, Gitea and phpMyAdmin on the ports 8101 to 8105, with the password `lab-password`.
3. Put the recorder in front of each and let the scripts use the site:

   ```bash
   mkdir raw
   ./wafbench record -listen 127.0.0.1:9101 -to http://127.0.0.1:8101 -out raw/raw-wpa.jsonl &
   SRC=/path/to/clones python3 bench/wp.py a       # b on 9102, raw-wpb
   SRC=/path/to/clones python3 bench/apps.py git   # git 9104, drp 9103, pma 9105
   ```

   The recorder keeps cookies and passwords. Never put it in front of a real site.
4. `./wafbench build -src /path/to/clones -raw raw -out corpus`

`./wafbench train -corpus corpus -text text` writes `internal/waf/detect/model.bin`. `text` is a folder with `.txt` files of harmless sentences, one per line. The shipped model used sentences and code examples from tldr-pages and the Rust book.

## Sources

| Source | Licence | Used for |
|---|---|---|
| [swisskyrepo/PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) 22a2a5f | MIT | train |
| [coreruleset/coreruleset](https://github.com/coreruleset/coreruleset) f6d2825, the tests | Apache-2.0 | train |
| [ada-url/url-various-datasets](https://github.com/ada-url/url-various-datasets) 96a6fdd | MIT or Apache-2.0 | train, dev, test |
| [tldr-pages/tldr](https://github.com/tldr-pages/tldr) 091b05d | CC BY 4.0 | train |
| [rust-lang/book](https://github.com/rust-lang/book) 0dc9b6b | MIT or Apache-2.0 | train |
| [wallarm/gotestwaf](https://github.com/wallarm/gotestwaf) 5daeba0 | MIT | dev, test |
| [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) 7d56adf | MIT | dev, test |
| [laravel/docs](https://github.com/laravel/docs) e53aa7b | MIT | content for dev, test |
| [openappsec/mgm-web-attack-payloads](https://github.com/openappsec/mgm-web-attack-payloads) eb606fd | GPL-3.0 | test only |
| WordPress theme test data, Contact Form 7, Classic Editor | GPL | content and plugins of the recorded sites |

None of their content is in this repository. The classifier holds only 65536 numbers that were fitted to the train split.
