# Security policy

## Report a vulnerability

Do not open a public issue for a security problem. Use the private vulnerability report form of the GitHub repository. Give the version, a description and the shortest steps that show the problem.

## Supported versions

Only the latest build from this repository has support.

## Intended use

Lantern runs shell commands and security tools, and it sends network traffic. Use it only on systems that you own, or with written permission from the owner. You are responsible for the scope, the rules of the test and the law.

## Deploy safely

- **Keep the API on localhost.** The compose file publishes only `127.0.0.1:8787`. For access from a different host, use an SSH tunnel, or use TLS 1.3 with client certificates (`-tls-cert`, `-tls-key`, `-tls-client-ca`).
- **Do not publish the recording proxy.** It holds the traffic of the target.
- **Treat an API token as administrator access.** An administrator can run commands in the container.
- **Keep the unsafe administrator routes off.** They stay off until you set `LANTERN_ALLOW_UNSAFE_ADMIN_ENDPOINTS=1`.
- **Use a new database and new keys.** Do not use a database from a prebuilt ARTEX image.
- **Limit the outbound network.** The container needs access to the LLM provider and to the authorized targets only.
- **Do not give the container more rights.** The image runs as root, because raw `nmap` scans need it. Keep `no-new-privileges`. Never use `privileged: true`, and never mount the Docker socket.
- **Examine each skill.** A skill can tell an agent to run commands.

## Supply chain

- `Dockerfile.safe` pins each base image by digest.
- The image compiles Lantern from this source. It does not use a prebuilt Lantern or ARTEX image.
- `go.mod` has no `replace` directive, and the build verifies the module checksums.
- `scripts/mk.sh verify` examines the image for the known markers of the November 2026 ARTEX backdoor. [UPSTREAM.md](UPSTREAM.md) gives the details.

## Known risks

1. **Source origin.** The upstream source came from a mirror. The build proves that the binary agrees with this source. It does not prove that the source agrees with the last release of the first author.
2. **Dependencies.** No person did a line-by-line review of the Go modules, system packages, npm packages and Chromium.
3. **Root and the browser.** Chromium runs as root with `--no-sandbox`. The container is the security boundary, not the browser.
4. **The guard cannot see all commands.** The scope guard reads tool input before a tool runs. A script file can hide a target from it. The guard does not check the IP address of a host name. Use `docker-compose.restricted.yml` as the outer control.
