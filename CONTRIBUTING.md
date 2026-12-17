# Contributing a New Rule

Every security rule lives in `src/rules/<rule-id>.ts` and implements `RuleDefinition`:

1. Create `src/rules/my-new-rule.ts` exporting `myNewRule: RuleDefinition` with `id`, `title`, `severity` (`high` | `medium` | `low`), `description`, and `check(ctx: RuleContext): Finding[]`.
2. Register `myNewRule` in `ALL_RULES` inside `src/rules/index.ts`.
3. Add vulnerable and safe fixtures under `tests/fixtures/` and assert both in `tests/rules.test.ts`.
4. Run `npm run lint && npm test && npm run build` before opening a pull request.
