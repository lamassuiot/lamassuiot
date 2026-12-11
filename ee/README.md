# Lamassu Enterprise (`ee/`)

This directory is reserved for the Enterprise components of Lamassu IoT. Today
it contains no code: only this file and [LICENSE](LICENSE).

## License

Everything under `ee/` is licensed under the
[Lamassu Enterprise License](LICENSE), not under the `AGPL-3.0-only` license of
the core. The root [LICENSE](../LICENSE) does not apply to this directory, and
the [Scope](../LICENSING.md#scope) section of `LICENSING.md` lists `ee/` as an
exception.

Enterprise components may be used only under a written commercial license
agreement with LKS S. Coop. Their source code is publicly visible so that anyone
can read and review it; that visibility grants no right to use them.

## Boundary with the core

- The core is everything outside `ee/`. It is offered under `AGPL-3.0-only` or,
  as an alternative, under a commercial license (see
  [LICENSING.md](../LICENSING.md)).
- Code outside `ee/` does not import anything under `ee/`, so the core stays
  usable under `AGPL-3.0-only` alone.
- The container images built from [`ci/`](../ci/) copy only core directories.
  They contain no Enterprise code, and the license files they ship under
  `/licenses/` are those of the core.
- Third-party components keep their own licenses and notices.

## Getting a commercial license

Contact LKS S. Coop. at <lamassu@lksnext.com> or through
<https://www.lamassu.io>. The text of the commercial license agreement is
provided with the agreement; it is not published in this repository.

## Contributing

Contributions to `ee/` require a written contribution or assignment agreement
with LKS S. Coop. Contact LKS S. Coop. before opening a pull request that
touches this directory.
