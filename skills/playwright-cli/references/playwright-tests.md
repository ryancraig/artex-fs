# Running Playwright Tests

To run Playwright tests, use the `npx playwright test` command, or a package manager script. So that the interactive html report does not open, use the `PLAYWRIGHT_HTML_OPEN=never` environment variable.

```bash
# Run all tests
PLAYWRIGHT_HTML_OPEN=never npx playwright test

# Run all tests through a custom npm script
PLAYWRIGHT_HTML_OPEN=never npm run special-test-command
```

# Debugging Playwright Tests

To debug a Playwright test that fails, run it with `--debug=cli` option. This command pauses the test at the start and prints the debug instructions.

**IMPORTANT**: run the command in the background. Check the output until the command prints `Debugging Instructions`. Make sure to stop the command after you have finished.

When the command prints instructions that contain a session name, use `playwright-cli` to attach the session and explore the page.

```bash
# Run the test
PLAYWRIGHT_HTML_OPEN=never npx playwright test --debug=cli
# ...
# ... debugging instructions for "tw-abcdef" session ...
# ...

# Attach to the test
playwright-cli attach tw-abcdef
```

Keep the test running in the background while you explore and look for a fix.
The test pauses at the start, so step over or pause at a particular location
where the problem is most likely to be.

Every action you perform with `playwright-cli` generates Playwright TypeScript code for that action.
This code appears in the output, and you can copy it directly into the test. Most of the time, the fix is to update a specific locator or an `expect` assertion. But the cause can also be a bug in the app. Decide for yourself.

After you fix the test, stop the background test run. Rerun it to check that the test passes.
