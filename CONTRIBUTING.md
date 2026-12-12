# Contributing

You need Go 1.27 or newer. Docker is needed only for the fault-injection tests.

```sh
make            # vet, test and build bin/eriw
make e2e        # cause real faults in a disposable container and check that they are found
make fuzz       # fuzz the packet decoder and the parsers for a minute each
```

`make e2e` runs a privileged container with its own network and PID namespaces. It changes nothing on the host.

## Adding a check

Checks live in `internal/diagnose/checks.go`. A check is a function from the last minute of snapshots to a result.

1. Return `skip` with the reason if the data is not there. Never report OK for something that was not examined.
2. Say what was seen, what it means for the person reading, and what to do next.
3. Remember that the kernel counts TCP and UDP events per network namespace. Use `count`, `total` or `worst`, which cover
   pods, rather than `Kernel.Rates`.
4. Add cases to `diagnose_test.go`: one that triggers it and one that looks similar but is healthy.
5. If the fault can be caused on purpose, add it to `test/e2e`.

## Rules the code keeps

- Read-only. No sysctl, route, firewall or socket is ever changed.
- No traffic the user did not ask for.
- Text from outside, such as process names, DNS names and recordings, goes through `model.Clean` before it is shown.
- Everything that grows has a limit.
- No CGO.

The layout is described in [docs/SPEC.md](docs/SPEC.md).
