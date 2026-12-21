# Report format

Follow the user's requested format first. Otherwise use the active skill's specialized template, including its identifiers, verdict and evidence rules. Use the structure below when no specialized template applies. Omit empty sections. Mark unavailable measurements and checks explicitly.

```markdown
## Summary
<2–4 sentences: what was analysed, the overall verdict, the single most important action.>

**Scope:** <files / dirs / commit range / PR>   **Language(s):** <…>   **Tools run:** <linters/tests actually executed, or "none (static reading only)">

## Findings

### F1 — <short title> · <severity> · <confidence>
- **Where:** `path/to/file.ext:LINE[-LINE]` (function/class name)
- **What:** <the defect in one or two sentences>
- **Why it matters:** <concrete impact: input → wrong output / crash / exploit / cost>
- **Evidence:** <code excerpt ≤ 10 lines, tool output, or reasoning trace>
- **Fix:** <the change; a minimal diff when possible>
- **Verify:** <test or command that proves the fix>

### F2 — …

## Not checked / limits
<What you could not run or see (no network, no DB, generated code, missing deps). Assumptions made.>

## Next steps
<Ordered list, highest value first. At most 5.>
```

Conventions:
- Paths are relative to the repository root and always include a line number.
- Diffs use unified format (```diff) and are minimal: only the lines that change plus 2–3 lines of context.
- Number findings `F1…Fn` in descending severity so they can be referenced in follow-up ("apply F2 and F4").
- When writing a generic finding as a PR comment without a review template, keep the Summary and the Findings list only.
