# PR Review Checklist & Severity Rubric

## Severity Labels
- **Blocker (High):** Security vulnerability, data loss, broken contract, or guaranteed crash.
- **Should Fix (Medium):** Edge-case bug, missing error handling, performance hotspot, or missing test.
- **Nit (Low):** Naming clarity, minor formatting, or optional cleanup.

## Reviewer Checklist
- [ ] **Scope:** Changes stay focused on the PR description (no unrelated churn).
- [ ] **Correctness:** Boundary conditions, empty inputs, and error paths handled cleanly.
- [ ] **Security:** Parameterized SQL, escaped output, auth checks on every protected route, no secrets committed.
- [ ] **Tests:** New behavior and fixed bugs are covered by focused automated tests.
- [ ] **Observability & Docs:** User-facing changes, env vars, or breaking APIs are documented.
