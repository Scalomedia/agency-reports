# agency-reports

Scalomedia reports, served at `https://scalomedia.com/reports/<folder>`.

- Each report lives at `<folder>/index.html` (lowercase letters, numbers, hyphens).
- Every report is encrypted with `_tools/protect.py` (AES-256-GCM, PBKDF2-SHA256 600k).
  This repo is public, so each report gets its own long random password
  (`python3 _tools/protect.py --gen`). Never commit an unencrypted report.
- GitHub Pages serves this repo at scalomedia.github.io/agency-reports;
  scalomedia.com's vercel.json rewrites `/reports/:slug` to `:slug/index.html` here.
- Folders starting with `_` are not published.
