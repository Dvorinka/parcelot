# TODO

There is one queue, so nothing here can go stale:

- **What to do and when it counts as done:** [docs/product/roadmap.md](docs/product/roadmap.md)
- **Status of each task:** [docs/development/execution-state.json](docs/development/execution-state.json)
- **How to work:** [docs/development/autonomous-loop.md](docs/development/autonomous-loop.md)

Next task:

```sh
jq -r '. as $r | ([.tasks[]|select(.status=="completed").id]) as $d
  | first(.tasks[]|select(.status=="in_progress")), first(.tasks[]|select(.status=="pending" and (.needs-$d==[])))
  | "\(.id) \(.title) [\(.status)]"' docs/development/execution-state.json | head -1
```
