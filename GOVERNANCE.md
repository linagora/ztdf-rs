# Governance

ztdf-rs is an open project. Anyone may use it, report issues and contribute under the rules of [CONTRIBUTING.md](CONTRIBUTING.md), and organisations take part on equal terms.

## Roles

- **Contributors** open issues and pull requests.
- **Maintainers**, listed in [MAINTAINERS.md](MAINTAINERS.md), review and merge pull requests, triage issues, publish releases and handle vulnerability reports.

## Decisions

Maintainers decide by lazy consensus: a proposal made in an issue or a pull request is accepted once the maintainers agree, or when no maintainer objects within a week. A change of the public interface, of the formats supported or of this document needs the approval of a majority of the maintainers. A maintainer does not merge their own pull request without another maintainer's approval, unless they are the only maintainer.

## Becoming a maintainer

A maintainer may propose a contributor whose contributions have been significant and sustained, who becomes a maintainer with the approval of a majority of the maintainers. A maintainer may step down at any time, and one who has been inactive for a year may be moved to emeritus status. The project seeks maintainers from more than one organisation.

## Releases

Maintainers publish the crates on crates.io and the WebAssembly package on npm from tagged commits whose CI passed. Versions follow [Semantic Versioning](https://semver.org/).
