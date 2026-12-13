# Makefile Rules (PART 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never make CI call `make` when AI.md requires provider-native explicit steps.
- Never build or test Go code on the host.
- Never write generated binaries, coverage, or runtime data into the repository.

## CRITICAL - ALWAYS DO
- Keep exactly the six specified Makefile targets: `build`, `test`, `release`, `docker`, `clean`, and `help`; CI runs its checks directly.
- Use absolute project paths and the shared project-scoped cache/temp directories.
- Match every target to its documented command and output location.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Is Makefile the CI interface? | No; CI spells out the required commands. | PART 25, 27 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Project temp root` | The project-scoped temporary directory outside the checkout. |

## QUICK REFERENCE
- Keep the six specified targets and place generated outputs and test data outside the repository.

---
For complete details, see AI.md PART 25
