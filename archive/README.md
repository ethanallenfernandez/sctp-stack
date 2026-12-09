# Archive

The implementation before the re-architecture (`docs/devs/re-architecture.md`),
kept as a reference for the rewrite. It is frozen: do not change it, and do not
include anything from it in the new tree.

It still builds and tests on its own, into `archive/build/`:

    make -C archive test

Its RFC conformance suites list the requirements that failed at the time in
`tests/rfc/known_failures.hpp`.
