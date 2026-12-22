# Package inventory coverage

Use `ciphermend scan -root PATH` to inspect `inventory.dependencies`, `inventory.coverage` and `inventory.gaps`. Ciphermend reads recognized filenames in nested directories within scope. A declaration describes a file at the scanned commit. Only separate resolution evidence can establish which version a build uses.

| Ecosystem | Inputs | Coverage |
| --- | --- | --- |
| Go | `go.mod` | Requirements, replacement and exclusion constraints. A compatible isolated module graph can provide resolution evidence. |
| npm | `package.json`, `package-lock.json` | Declarations and supported lockfile entries. See [JavaScript coverage](javascript.md) for automatic repair limits. |
| PyPI | `requirements.txt`, `requirements.in`, `requirements-*.txt` and related files, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `uv.lock`, `poetry.lock`, `pylock.toml` | [Selected exact pins](python-inventory.md#dependency-declarations), including optional and development groups. No environment resolution. |
| Cargo | `Cargo.lock` | Generated `[[package]]` records with literal names and versions, including workspace packages. Supports version 3 and 4 headers or no header. |
| Maven | `pom.xml` | Direct project dependencies with literal group, artifact and version. Skips inherited versions, properties, dependency management, plugins and profiles. |
| NuGet | `packages.lock.json` | Format 1 or 2. Reads each target framework in sorted order. Includes direct, transitive and centrally transitive package entries with an exact `resolved` value. Skips project references. |
| RubyGems | `Gemfile.lock` | Top-level gem versions under `GEM` → `specs`. Skips nested constraints, path and Git sources and platform-specific suffixes. |
| Composer | `composer.lock` | Exact tags in `packages` and `packages-dev`, including tags prefixed by `v`. Skips development branches. |

## Interpretation and limits

The Cargo, Maven, NuGet, RubyGems and Composer adapters read declarations only. They run no build tools, evaluate no expressions and make no package queries. They set `resolved` to false. The lockfile version appears in the inventory and the CycloneDX requirement property. Directness is recorded only where explicit. Repeated declarations across frameworks can appear more than once. Only the existing selected Go and npm adapters support advisory matching and automatic upgrades.

These five adapters retain a restricted package name and version, manifest path and ecosystem. They ignore source URLs, credentials in remote metadata, checksums and scripts. Private package names and file paths can still be visible to authorized inventory readers. Treat exported inventories as repository data.

Version parsing accepts two to four numeric components and selected release qualifiers. Unsupported coordinates are omitted and counted as a coverage gap. These adapters support a subset of each format. Ambiguous JSON keys, XML directives, unsupported Cargo syntax, invalid UTF-8 and oversized input fail the file without contributing partial declarations. The scan caps each file at 4 MiB and the combined inventory at 20,000 observations. An omitted or unreadable declaration provides no evidence about the safety of a dependency.
