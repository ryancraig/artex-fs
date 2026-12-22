## Summary

<!-- Tell what this change does and why. -->

## Checks

<!-- Name each check that you did not run. -->

- [ ] `scripts/mk.sh check`
- [ ] `scripts/mk.sh test`
- [ ] `python3 ci/go-tests-isolated.py` with a test database
- [ ] `scripts/mk.sh image verify`, when the image or a skill changed

## Rules

- [ ] The change does not hide Lantern from the owner of a target.
- [ ] Each new JSON boundary has a closed CUE definition.
- [ ] Each new dependency has a pinned version.
- [ ] The change has no data from a pentest of a real system and no secrets.
