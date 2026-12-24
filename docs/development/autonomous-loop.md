# Working loop for agents

Self-contained: assume you have no chat history.

## Before the first task

```sh
export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
just compose-up && until docker exec parcelot-postgres psql -U parcelot -d parcelot -c 'select 1' >/dev/null 2>&1; do sleep 1; done
just web-install && just test
```

If `pnpm` fails with `MODULE_NOT_FOUND` under `~/.cache/node/corepack`, the
corepack cache is broken: `npm i -g pnpm@12.21.0`. Do not change the pinned version.

To see the product with real data, run the API and web app (`just api`,
`just web`), then `PARCELOT_EMAIL=... PARCELOT_PASSWORD=... scripts/dev-seed` with the
bootstrap credentials from `.env`. If port 5173 is taken, vite picks another;
read its output.

## Loop

1. Read `AGENTS.md`, then this file. Run `scripts/autonomy-lock acquire`; if it
   prints `busy`, stop.
2. `git status`. Never discard changes you did not make.
3. Get the next task from `docs/development/execution-state.json` using `jq`
   (an `in_progress` task comes first, otherwise the first `pending` task whose
   `needs` are all `completed`).
4. Read that task in `docs/product/roadmap.md`. Set it to `in_progress`.
5. Branch from an up-to-date `main`: `agent/<task-id>-<short-name>`.
6. **Reproduce the problem first.** If it no longer exists, record that as
   evidence and complete the task. Do not build something for a solved problem.
7. Implement the smallest complete change: migration, store, API, OpenAPI,
   generated client (`just web-generate`), UI, tests, docs. Skip what does not apply.
8. Check every "Done when" line by using the product, not only by running tests.
9. Run the gate for what you touched (table below). Fix causes, not symptoms.
10. In the ledger set `completed` and write `evidence`: the commands you ran and
    what they showed. Update `CHANGELOG.md`.
11. Commit locally. Push or open a PR only when the owner has asked for it.
12. `scripts/autonomy-lock release`, then start again at step 1.

| Touched | Run |
| --- | --- |
| Anything | `./scripts/verify` |
| Store, API handlers, migrations | `just backend-dbtest` |
| Workers, sandbox, scanners | `./scripts/verify --runtime` |
| UI | 1440px and 390px, light and dark, with seeded data |
| OpenAPI | `just web-generate`, commit the result |

## Never

- Fake data, results, connections or buttons that do nothing.
- Run repository, package-manager, scanner or agent code inside `parcelot-api`.
- Edit an applied migration. Next number is one above the highest in `migrations/`.
- Never reintroduce the retired earlier brand in code or docs; historical migration SQL is immutable.
- Skip, delete or loosen a test to get green. A skipped test is not a passed test.
- Commit secrets, force-push, reset shared databases, or delete others' work.
- Start more than one implementation agent at a time.

## Stuck?

After two failed attempts at the same thing, write what you tried in the task's
`evidence`, set it back to `pending`, and take the next task. Use `blocked_user`
only for secrets, money, legal, the product name, or destroying real data.
Everything else: choose the safer option and continue.

## Commits

End with `Authored By: TDvorak <info@tdvorak.dev>` above any co-author line.
