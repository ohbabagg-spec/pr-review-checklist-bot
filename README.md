# PR Review Checklist Bot

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-blue)](#quickstart)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A lightweight **hybrid pull-request code review assistant** combining deterministic static checks (`pr_checker.py`) with a structured review scorecard (`checklist.md`). Catch common Python, JavaScript, SQL, and security bugs before a human reviewer even opens the diff.

---

## Deterministic Rules Checked

- Dynamic code execution (`eval`, `exec`, `new Function`)
- Unsafe shell execution (`subprocess.*(..., shell=True)`, `os.system`)
- Unsafe deserialization (`pickle.loads`, `yaml.load` without `SafeLoader`)
- Potential SQL string interpolation inside `execute(f"...")`
- DOM XSS sinks (`innerHTML =`, `dangerouslySetInnerHTML`)
- Leftover debug markers (`breakpoint()`, `debugger;`, `TODO:` / `FIXME:`)
- Bare `except:` clauses that silently swallow errors

## Quickstart

```bash
# Scan a directory or file
python pr_checker.py path/to/changed/files

# Fail CI on high-severity findings and write Markdown summary
python pr_checker.py . --fail-on high --markdown review-summary.md
```

## Files

- `pr_checker.py` — Zero-dependency line-level static diff/code reviewer
- `checklist.md` — Copy-paste GitHub PR review template & severity rubric
- `LICENSE` — MIT License

## License

Released under the [MIT License](LICENSE).
