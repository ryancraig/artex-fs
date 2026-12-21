## Summary

<!-- Tell what this change does and why. -->

## Checks

<!-- Name each check that you did not run. -->

- [ ] `make check`
- [ ] `make test`
- [ ] `python3 ci/go-tests-isolated.py` with a test database
- [ ] `make image && make verify`, when the image or a skill changed

## Rules

- [ ] The change does not hide Lantern from the owner of a target.
- [ ] Each new JSON boundary has a closed CUE definition.
- [ ] Each new dependency has a pinned version.
- [ ] The change has no engagement data and no secrets.
