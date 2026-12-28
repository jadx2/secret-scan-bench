# secret-scan-bench

Compares four secret scanners on any Git repository, whatever its language: [Gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1, [Betterleaks](https://github.com/betterleaks/betterleaks) 2.0.3, [TruffleHog](https://github.com/trufflesecurity/trufflehog) 3.101.0 and [Kingfisher](https://github.com/mongodb/kingfisher) 2.25.0.

It works on a temporary copy, leaves live credential checks off and prints no secret values.

## How another team can test its own repository

Needs a Mac with Apple silicon, Python 3.9+, Git, OpenSSL and a signed-in GitHub CLI (`gh`). A run takes about 90 seconds on a small or medium repository.

1. **Get the tool.** `setup.sh` downloads the four scanners at the versions above and verifies them.

   ```sh
   git clone https://github.com/jadx2/secret-scan-bench
   cd secret-scan-bench
   sh setup.sh
   ```

2. **Run it** on an up-to-date full clone, not a shallow one. Results go to `results/<repo-name>.json`.

   ```sh
   python3 bench.py repo <path-to-repo>
   ```

3. **Review the real findings** (`native`). Open each file and line listed and mark it *real*, *test value* or *not a secret*. Only someone who knows the repository can do this, and it matters most.
4. **Add the leaks you already know about**, such as rotated keys or past incidents, and check which scanners found them. None of the four detects a binary keystore, for example.
5. **Compare the planted results** (`seeded`) with the reference below, and check the times (`timing`). A large difference deserves a look.
6. **Decide with the table below**, and rotate any real credential found, even if it was deleted from the code.

| What you see | What to do |
|---|---|
| Nothing unusual | Betterleaks on pull requests |
| Betterleaks flags many test values | Ignore those test files or values first; then block pull requests |
| TruffleHog finds real credentials that Betterleaks missed | Add a monthly TruffleHog audit |
| A known leak that no scanner found | Add a specific rule, such as rejecting key files by name |
| Full history takes minutes | Scan only new commits on pull requests; run full history on a schedule |

**Keep `results/` private.** It holds no secret values, but it lists where credentials are, plus a short hash of each value. Git ignores the folder.

## Reference results

Planted secrets, default settings. Flask, Express and Gin gave nearly the same percentages.

| | Gitleaks | Betterleaks | TruffleHog | Kingfisher |
|---|---:|---:|---:|---:|
| Provider tokens and keys found | 92% | 99% | 94% | 94% |
| Passwords and generic keys found | 34–39% | 75–79% | 25% | 20% |
| Harmless look-alikes wrongly flagged | 15–16% | 23–24% | 0% | 0% |

## Optional: the public-code test

This scores the scanners on [CredData](https://github.com/Samsung/CredData), hand-labelled code from public repositories. The result does not depend on your repository, so most teams can skip it. The download takes about 20 minutes and 2.5 GB.

```sh
git clone --depth 1 https://github.com/Samsung/CredData corpora/CredData
python3 -m venv .venv && .venv/bin/pip install pybase62==1.0.0
.venv/bin/python fetch_creddata.py
python3 bench.py corpus
```
