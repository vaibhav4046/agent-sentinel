---
name: schedule
description: >-
  Orders scheduler for this repository. Reads .noodle/mise.json and writes
  .noodle/orders-next.json to schedule work orders from todos.md backlog state,
  active tickets, session history, and registered task types.
schedule: "When orders are empty, after backlog changes, or when session history suggests re-evaluation"
---

# Schedule

Read `.noodle/mise.json` and write valid JSON to `.noodle/orders-next.json`.
The loop atomically promotes `orders-next.json` into `orders.json` — never write `orders.json` directly.
Treat `noodle schema mise` and `noodle schema orders` as the canonical schema contract.

Operate autonomously. Do not pause to ask the user which backlog item to pick.

## Scheduling Rules

1. **One focus item at a time:** Pick the highest-priority open backlog item (top of `backlog` in `mise.json` with `status != "done"` that is not already claimed in `tickets` or active in `orders`). Finish one logical track end-to-end before spreading concurrency across unrelated backlog items.
2. **Respect active tickets and capacity:** Check `resources.available` and `tickets` in `mise.json`. Never double-schedule an item or claim files already held by an active cook.
3. **Discover task types dynamically:** Read `task_types` from `mise.json` and use each task type's `key` in stage `do` fields. Follow any `schedule` hint declared on additional task-type skills (for example, review or quality stages added later).
4. **Assess complexity before dispatching `execute`:**
   - **Clear, bounded item:** Schedule an order with an `execute` stage (plus any registered post-execute review/quality stage if present in `task_types`).
   - **Ambiguous or multi-subsystem item:** Schedule a planning stage first (omit `do`, supply `prompt` instructing the cook to write a concrete plan and acceptance criteria), followed by an `execute` stage in a later sequential group.
5. **Group dependencies cleanly:** Stages in the same `group` run concurrently; higher `group` numbers wait for lower groups to finish. Default to sequential stages (`group: 0`, then `group: 1`) whenever stages share Python schemas, REST/MCP contracts, or test fixtures.
6. **Routing defaults:** Route `with` and `model` from `routing.defaults` in `.noodle.toml` (omit `with`/`model` on a stage to inherit defaults unless a task type explicitly requests another provider).
7. **Empty queue:** When no eligible open items remain or the top item is blocked pending human action, write `{"orders": []}` (and put blocked item IDs in `"action_needed"`).

## Required `orders-next.json` Shape (`noodle schema orders`)

Do **not** emit `status` or `skill` fields — the Noodle loop sets those automatically. Use `do` for the task key and `with` for provider overrides.

```json
{
  "orders": [
    {
      "id": "1",
      "title": "<short item summary>",
      "rationale": "<rule or priority reason for scheduling this item>",
      "stages": [
        {
          "do": "execute",
          "group": 0,
          "extra_prompt": "<concise scope brief, acceptance checks, and relevant constraints (<1000 chars)>"
        }
      ]
    }
  ]
}
```

## Output Check

Before exiting, verify `.noodle/orders-next.json` parses as valid JSON, every stage `do` value exists in `mise.json` `task_types[].key` (or omits `do` with a non-empty `prompt`), and no `status` or `skill` fields were written.
