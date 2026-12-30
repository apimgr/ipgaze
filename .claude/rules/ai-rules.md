# AI Assistant Rules (PART 0, 1, 33)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never treat code, docs, IDEA.md, task lists, or prior audits as authority over AI.md.
- Never edit AI.md; record a genuine AI.md contradiction only in the designated template issue inbox.
- Never guess project behavior or silently ignore a requirement.
- Never leave completed work in TODO.AI.md or findings only in chat.

## CRITICAL - ALWAYS DO
- Fingerprint AI.md, IDEA.md, SPEC.md, and task files before each new PART or TODO item; reread only changed sections.
- On first session, refresh every mapped `.claude/rules/*.md` file when the directory is missing or outdated; use the PART-to-file table in AI.md PART 0.
- At session start, follow the full initialization sequence in PART 0, including loader, memory, and task-file checks; do not fabricate project memory.
- Treat SPEC.md as the only project-level override, AI.md as the implementation authority, and IDEA.md as product scope.
- If a requirement is clear but seems suboptimal, follow it and flag the concern; if it remains ambiguous or contradictory after reading the owning PART and IDEA.md/SPEC.md, stop the affected work and ask rather than inventing an interpretation.
- Keep README API paths relative; runnable URL examples use `https://YOUR_SERVER`, never `{official_site}`.
- Read each relevant AI.md PART before implementation and follow its cross-references.
- Before editing a topic, list its names, synonyms, files, paths, numbers, limits, and rule words; search code, tests, docs, config, i18n, templates, examples, directory trees, CI, Makefiles, instructions, IDEA.md, TODO.AI.md, and `.claude/rules/`; read and classify every hit, update every applicable statement, then search again and account for each remaining hit. Verify each claim against its owner, including type, ownership, ordering, transaction boundaries, and crash behavior between dependent steps.
- Keep IDEA.md focused on product scope and update it when product behavior changes.
- Remove each completed TODO.AI.md item in the same change that completes it; never mark it complete in place.
- Preserve existing user work; make complete implementations and verify their observable behavior.
- Keep generated/runtime artifacts out of the source tree.
- Follow the relevant PART checkpoints and checklists in order; tests required by the spec are part of implementation, not optional cleanup.
- Treat the project as incomplete until every applicable AI.md requirement and IDEA.md feature is implemented, every specified test and validation gate passes, and every applicable final checklist item is complete; a failed gate blocks commit.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Source of truth? | AI.md is the read-only implementation authority. | PART 0 |
| Where do unfinished project tasks go? | TODO.AI.md, and nowhere else as a substitute. | PART 0 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Specification` | AI.md is the implementation authority; IDEA.md defines project scope. |

## QUICK REFERENCE
- Before work: fingerprint the specs and task files, read the complete relevant PART and its references, make a spec-first change, and verify observable behavior. Finish each cross-reference before returning to the prior section; run the applicable PART checkpoint before advancing.
- When AI.md is large, locate PART boundaries and read the complete relevant PART sequentially in bounded slices; resume at the prior position after references.

<!-- Refreshed against AI.md revision 8b5a7b0a604c (2026-12-29). -->

---
For complete details, see AI.md PART 0, 1, and 33
