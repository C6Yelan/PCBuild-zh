English | [繁體中文](README.zh-TW.md)

# PCBuild-zh

**Archived: early prototype, no longer under active development.** The last version is [`v1.0.0`](https://github.com/C6Yelan/PCBuild-zh/releases/tag/v1.0.0). The repository is kept as a record of technical exploration.

PCBuild-zh was an early personal project that tried to combine AI with PC parts selection and build recommendations, using Taiwan retail parts data and Traditional Chinese answers. It did not fully reach the product goals originally planned, and main development has stopped.

## What it explored

The prototype tried to connect requirement understanding, parts retrieval, compatibility rules and LLM answers in a traceable pipeline, instead of letting a language model generate a build directly.

- **Retrieval**: PostgreSQL full-text search over the parts catalog, with optional Typesense. It is keyword-based retrieval; the project does not use embeddings or a vector database.
- **Compatibility rules**: candidates are filtered by rules such as CPU and motherboard socket, memory generation, case support for board size, and an estimated PSU wattage. The rules are incomplete.
- **LLM answers**: requests go to OpenAI-compatible providers (a Google GenAI client is also included), and responses pass through text checks before they are returned.
- **Data pipeline**: a crawler for public CoolPC (原價屋) pages, followed by parse, validation, staging and catalog merge steps.
- **Application and operations**: a FastAPI backend with account handling, a static web front end, Docker Compose deployment, and Loki/Grafana observability settings.

## Status and limitations

- Recommendation quality and budget allocation were not fully evaluated.
- Compatibility rules are incomplete and cannot replace manual checks.
- Parts data may be out of date.
- Some flows remain at prototype stage.
- Not suitable as a basis for real purchasing decisions or production use.

## Relation to PartsRadarTW

PCBuild-zh and [PartsRadarTW](https://github.com/C6Yelan/PartsRadarTW) work on the same problem area: Taiwan PC parts data. After this prototype, the work moved to a separate data-platform direction, price search and tracking, in a new repository written in TypeScript. PartsRadarTW is a new codebase and does not build on this one.

## Documentation

- [Documentation index](docs/README.md)
- [Project architecture](docs/project-architecture.md)
- [Smoke test](docs/SMOKE_TEST.md)
- [Releases](https://github.com/C6Yelan/PCBuild-zh/releases)

Main directories: `web/` (static front end), `backend/api/` and `backend/core/` (FastAPI), `backend/services/chat/` (retrieval, context pack, rule checks), `backend/services/crawler/` and `backend/services/catalog/` (data collection and queries), `backend/tools/` and `observability/` (operations).

## License

[MIT](LICENSE)
