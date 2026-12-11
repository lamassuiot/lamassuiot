# Lamassu Enterprise (`ee/`)

This directory is reserved for the Enterprise components of Lamassu IoT. Today
it contains no code: only this file and [LICENSE](LICENSE).

## License

Everything under `ee/` is licensed under the
[Lamassu Enterprise License](LICENSE), not under the `AGPL-3.0-only` license of
the core. The root [LICENSE](../LICENSE) does not apply to this directory, and
the [Scope](../LICENSING.md#scope) section of `LICENSING.md` lists `ee/` as an
exception.

Enterprise components may be used in production only under a written commercial
license agreement with LKS S. Coop. Without one, the [LICENSE](LICENSE) allows
copying, modifying, compiling, and running them only for development and
testing, including preparing contributions. Their source code is publicly
visible so that anyone can read and review it; that visibility grants no other
right.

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

Contributions to `ee/` are covered by the same agreements as the rest of this
repository: the Lamassu Individual Contributor License Agreement (ICLA) when you
contribute on your own behalf, or the Corporate Contributor License Agreement
(CCLA) when an organization has rights in your contribution. Both are published
with their signing instructions at <https://cla.developers.lamassu.cloud/>. They
license LKS S. Coop. to offer contributions under commercial terms, which is how
`ee/` is licensed, so no additional agreement is needed. You keep the ownership
of your contribution.

Signing the ICLA or CCLA is a condition for contributing; it does not grant any
right to use the Enterprise components. The right to build and run them while
you develop and test comes from the [LICENSE](LICENSE) in this directory.
