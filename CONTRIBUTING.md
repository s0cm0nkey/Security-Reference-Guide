# Contributing

Open a [GitHub pull request](https://github.com/s0cm0nkey/Security-Reference-Guide/pulls) for an addition or a fix. To report a reproducible problem, [open an issue](https://github.com/s0cm0nkey/Security-Reference-Guide/issues/new) with the page URL and what you observed.

## Suggest a resource

- Pick the most relevant page. Link to the upstream project or author and describe when a practitioner would use it. Mention any account, cost, or platform requirements.
- Verify the destination and, where practical, try the tool on a small sample. Say what you tested or where access was blocked. Use synthetic or public examples and credit the original source.
- When removing a resource, record the evidence that it’s broken or retired. A timeout or sign-in wall warrants a follow-up check.

## Check and publish

Use relative paths for links between pages. Run the internal link and anchor check from the repository root before submitting. GitHub runs the same check on pull requests and pushes to `main`.

```bash
python -m pip install -r requirements-docs.txt
python scripts/check_internal_links.py
```

The check covers repository-local paths and Markdown and HTML anchors. Verify external resources during review. If a page is added, moved, or renamed, update `SUMMARY.md` and any links to it.

After GitBook sync, open each changed page at its regular published URL. Confirm the updated content appears and follow the links, anchors, and navigation entries you changed.
