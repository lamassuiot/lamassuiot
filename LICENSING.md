# Licensing

## Lamassu IoT core

From the commit that adds this file (the transition commit) onward, the
Lamassu IoT core in this repository is offered, at your choice, under either:

- the GNU Affero General Public License, version 3 only (`AGPL-3.0-only`),
  whose full text is in [LICENSE](LICENSE); or
- a commercial license from LKS S. Coop., under a separate written agreement.

The commercial license is an alternative to `AGPL-3.0-only`, not an addition
to it. Its terms are agreed in writing with LKS S. Coop. and are not published
in this repository. To ask about a commercial license, contact LKS S. Coop.
through <https://www.lamassu.io>.

## Scope

`AGPL-3.0-only` covers every file in this repository: Go source code, OpenAPI
specifications, database migrations, Dockerfiles, workflows, documentation and
every other file, whether or not it carries a license notice. Source files do
not carry per-file license headers. The exceptions are:

- Code adapted from third parties, which keeps its own license and notice in
  the file and in [NOTICE](NOTICE). Today this is only
  [`core/pkg/models/timeduration.go`](core/pkg/models/timeduration.go), whose
  duration parsing and formatting functions come from the Go standard library
  under `BSD-3-Clause`.
- Third-party Go modules, which are not part of this repository and keep their
  own licenses (see [Third-party code](#third-party-code)).
- Enterprise components under [`ee/`](ee/), which are licensed under the
  [Lamassu Enterprise License](ee/LICENSE) (see
  [Enterprise components](#enterprise-components)).

The container images built from [`ci/`](ci/) ship `LICENSE`, `NOTICE` and this
file under `/licenses/`. They copy only core directories and contain no
Enterprise code.

## Versions published under MPL-2.0

Before the transition commit, the core was published under the Mozilla Public
License 2.0 (`MPL-2.0`). Those versions keep that license. This covers every
commit before the transition commit and the 321 tags published before it. The
last tags published under MPL-2.0 are the 19 `v3.8.1` tags (`v3.8.1` and the
module tags such as `backend/v3.8.1`), created on 2026-09-17 on commit
`438f9bd021bfc885cb9514f5eeb383ed89dab70c`. The transition does not withdraw or
change any license already granted.

The transition was applied to the `v4` branch on top of
`86717734794d5b469fb76e80edf4e264a0c4ccc7`, the candidate revision recorded in
ADR 0001 of `lamassuiot/lamassu-platform`.

## Third-party code

Third-party code keeps its own license:

- The Go modules this project depends on, listed in [go.mod](go.mod), are
  distributed under their own licenses. Their license and notice files are
  distributed with their source code and with the `vendor.zip` asset of each
  release.
- [`core/pkg/models/timeduration.go`](core/pkg/models/timeduration.go) contains
  code adapted from the Go standard library under `BSD-3-Clause`. Its license
  text is in [NOTICE](NOTICE).

## Enterprise components

Enterprise components live under [`ee/`](ee/) and are not covered by
`AGPL-3.0-only`. They are licensed under the
[Lamassu Enterprise License](ee/LICENSE): production use requires a written
commercial license agreement with LKS S. Coop.; without one, the license allows
copying, modifying, compiling, and running them only for development and
testing, including preparing contributions. Their source code is publicly
visible so that anyone can read and review it; that visibility grants no other
right. See [`ee/README.md`](ee/README.md) for the boundary with the core, the
contributor agreements and how to obtain a commercial license. Today `ee/`
contains no code.
