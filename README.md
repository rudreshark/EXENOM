# EXENOM

EXENOM is a web-based attack-surface and external security management platform for organizing authorized reconnaissance, exposure discovery, and security findings in one place.

## What it provides

- Web dashboard for managing security assessments
- External attack-surface management workflows
- Domain, DNS, HTTP, port, technology, vulnerability, email-security, firewall, and cloud-asset checks
- Optional command-line scanner in [`download/easm.py`](download/easm.py)
- Structured scan results and security reports
- Database-backed persistence with Prisma
- Docker and standalone deployment support

## Project structure

- `src/` – Next.js application and UI components
- `cli/` – command-line tooling
- `download/` – standalone scanner distribution
- `mini-services/` – supporting services
- `db/` and `prisma/` – database and schema configuration
- `examples/` – sample usage and data
- `tests/` – automated tests

## Requirements

- Node.js 18+ (or the version supported by the project dependencies)
- Bun is recommended because the repository includes `bun.lock`
- A configured database for persistence
- Docker and Docker Compose are available for containerized deployment

## Local development

```bash
bun install
bun run dev
```

Open <http://localhost:3000> in a browser. Configure the required database and application environment variables before using database-backed features.

Useful scripts include:

```bash
bun run build
bun run start
bun run lint
bun run easm
bun run easm-service
```

## Standalone scanner

The dependency-free scanner can be run from the `download` directory:

```bash
python3 download/easm.py scan example.com
python3 download/easm.py scan example.com --output json
```

Only scan systems and domains that you own or have explicit permission to assess. Follow applicable laws, engagement rules, rate limits, and responsible-disclosure practices.

## Deployment

See [`DEPLOY.md`](DEPLOY.md) for deployment-specific instructions. Docker users can start the configured services with:

```bash
docker compose up --build
```

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening an issue or pull request. Do not commit credentials, API keys, private scan results, or other sensitive data.

## License

See [`LICENSE`](LICENSE) for the project license.
