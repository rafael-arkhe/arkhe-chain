# USENIX Security 2027 (Cycle 2) — Double-Blind Manuscript

- **Registration deadline:** `2027-01-19`
- **Full paper deadline:** `2027-01-26`
- **Format:** Official USENIX LaTeX template (`usenix.sty`), up to **13 pages** body text (+ references, mandatory **Open Science** appendix, and **Ethics Considerations** appendix).
- **Source files:**
  - [`main.tex`](main.tex) — full double-blind skeleton pre-populated with verified `V01` TLC2 results (`2,896,925` generated / `813,790` distinct / `0` errors), F1–F6 Rust benchmarks, `42/42` tests, TikZ architecture diagram, Open Science appendix, and Ethics appendix.
  - [`references.bib`](references.bib) — verified standards and primary references only (no fabricated entries).

## Next Steps Before Submission

1. Download the official USENIX LaTeX style file from <https://www.usenix.org/conferences/author-resources/paper-templates> and swap the fallback `geometry` line in `main.tex`.
2. Complete the systematic Related Work review (`% TODO(related-work)` in Section 2).
3. Replace `[ANONYMOUS_ARTIFACT_URL]` with an anonymized artifact repository/archive containing `formal/`, `crates/sadi-abin-afir-verifier/`, and benchmark scripts.
4. Perform a final double-blind audit on the compiled PDF (metadata, links, self-citations, and whether to pseudonymize internal project names).

## Compile

```bash
pdflatex main
bibtex main
pdflatex main
pdflatex main
```
