# Provenance of vendored sources

Both are private repositories of juhanimerilehto, cloned with `gh` and
vendored with their `.git` directories removed. History lives upstream.

| Component | Repository | Commit at vendoring | Licence |
| --- | --- | --- | --- |
| scadawatch 0.3.1 | github.com/juhanimerilehto/scadawatch | `38be794287afdb8cdff03c6ec428fc1cc91b97f7` | MIT |
| artex-lite-hornet (dev, pre-1.0) | github.com/juhanimerilehto/artex-lite-hornet | `894933234b36a8bb67d1754dc593e818c0ef72c9` | AGPL-3.0 |

Vendored 2026-12-06. To refresh:

```sh
gh repo clone juhanimerilehto/scadawatch scadawatch
gh repo clone juhanimerilehto/artex-lite-hornet artex-lite-hornet
rm -rf scadawatch/.git artex-lite-hornet/.git
```
