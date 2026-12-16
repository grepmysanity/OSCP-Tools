# How to read these samples

These examples are **fictional writing models**, not actual exam reports, successful submissions or official templates. No target was contacted to produce them. The addresses are documentation ranges, credentials are fake, proof strings explicitly say FICTIONAL, and evidence filenames describe screenshots you would need to collect yourself.

| Sample | Best use | Source | PDF |
|---|---|---|---|
| Linux standalone | Concise, reproducible foothold-to-root narrative | [Markdown](01-linux-standalone.md) | [PDF](01-linux-standalone.pdf) |
| Windows standalone | Multi-stage access, tool provenance and cleanup | [Markdown](02-windows-standalone.md) | [PDF](02-windows-standalone.pdf) |
| AD chain | Credential provenance and separate proof for each host | [Markdown](03-ad-chain.md) | [PDF](03-ad-chain.pdf) |
| Combined assessment | Whole-report structure, completed targets and honest partial results | [Markdown](04-combined-assessment.md) | [PDF](04-combined-assessment.pdf) |

## What to copy about the writing

Use this sequence for each material step: **context -> command/action -> observation -> interpretation -> next decision -> evidence reference**. Keep operator commands separate from commands entered in a remote shell, SQL client or PowerShell session. Record target identity again when a new session is established.

A weak sentence is “I ran a tool and got root.” A stronger explanation identifies the relevant sudo rule, the property that permits command execution, the exact invocation, and the resulting uid 0 and proof-file access. The Linux sample demonstrates that progression without reproducing every irrelevant enumeration result.

The Windows sample records the initial SQL settings and the changes that require cleanup. The AD sample gives each credential a source and validates each host independently. The combined sample includes an incomplete standalone target; it does not invent access to make the report look finished.

## Evidence depth

- State the input identity and relevant privilege before exploitation.
- Include sufficient commands, arguments, paths and observed output for reproduction.
- Identify unmodified public tools by source/build; document changes and include modified source where required.
- Pair conclusions with their supporting observation. A banner, group name or tool success message alone is often insufficient.
- Use clear evidence IDs. Preserve original screenshots; captions explain their meaning.
- Record negative results that affect a decision, not every command typed.
- Distinguish observed cleanup from cleanup that remains pending.

The sample transcripts are intentionally abbreviated at a few nonessential points. Real evidence should preserve the relevant complete output. **No screenshot images or binary hashes were fabricated.** An actual report must contain your own original evidence and observed values.

## Formatting and editing

Each example has a summary, prerequisites, numbered progression, result validation, corrective actions and an evidence register. The PDFs demonstrate consistent typography, code wrapping, tables, page numbers and chapter breaks. The training banner is repeated in the page header to prevent these examples being mistaken for real findings.

Edit the Markdown, keep screenshots beside it or use correct relative paths, and rebuild locally:

```sh
pandoc 01-linux-standalone.md -o my-linux-example.pdf --pdf-engine=weasyprint --css sample-style.css
```

For your real report, remove the fictional content and training stylesheet, and use your own facts. Do not turn sample transcripts into apparent evidence. These documents do not replace the current provider requirements.

## Current official reference

The [OffSec OSCP+ Exam Guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide) was checked on 2026-11-02 for documentation, proof and submission requirements. Recheck it for your actual attempt. These samples are not an OffSec endorsement or a guarantee of passing.

AI assistance must not be used during the exam or its reporting phase. Prepare and practice with these fictional references beforehand.
