# Source and configuration coverage

Ciphermend examines 80 source, configuration and material suffixes. A completed scan means the adapter ran. It leaves runtime reachability, deployment, security intent and key lifecycle for separate verification. The repository scope still controls which files are read.

## Existing adapters

| Suffixes | Detection |
| --- | --- |
| `.go` | Imported package calls and selected algorithms |
| `.js .cjs .mjs .jsx .html .htm` | JavaScript syntax and supported inline browser scripts |
| `.ts .tsx .mts .cts` | TypeScript, including TSX. Declaration files are excluded. |
| `.py .pyw` | [Python syntax trees](python-inventory.md), static imports, aliases and selected algorithms. Declaration stubs are excluded. |
| `.c .h .cpp .cc .hpp` | Selected OpenSSL API names |

## Additional lexical adapters

These 62 suffixes support inventory only. Each observation has a location and an explicit lexical evidence label. Verify the provider and purpose before acting on any match. An empty algorithm means the adapter could not resolve a recognized name safely.

| Suffixes | Signals |
| --- | --- |
| `.java .kt .kts .scala .sc .groovy .gvy .gradle` | JVM `getInstance` calls on named crypto and TLS classes |
| `.cs .csx .fs .fsx` | Selected .NET hash, key and randomness APIs |
| `.rs` | Rust digest constructors and digest calls |
| `.swift` | Swift hash and AES-GCM operations |
| `.m .mm` | CommonCrypto hashes and random byte calls |
| `.cxx .hh .hxx .ipp .inl .cu .cuh` | Selected OpenSSL calls |
| `.rb .rake .gemspec .ru` | Ruby Digest and OpenSSL digest calls |
| `.php .php8 .phtml` | PHP digest, HMAC, password hash and random byte calls |
| `.pl .pm` | Perl digest calls |
| `.dart` | Dart digest conversions |
| `.sql .psql` | MD5, SHA1 and HASHBYTES calls |
| `.sh .bash .zsh .ksh .fish` | Checksum utilities at the beginning of a command line |
| `.json .jsonc .yaml .yml .toml .ini .conf .cfg .properties .tf .tfvars .hcl .cnf .env` | Simple one-setting lines with a recognized algorithm, cipher or TLS value. Dedicated package manifests take precedence. |
| `.pem .key .pub .crt .cer .csr .p8 .pkcs8` | PEM opening labels and selected OpenSSH public-key prefixes. Key bodies and trailing comments stay out of reports. |

The lexical adapters use named patterns and bounded lookups. They do not run programs, resolve aliases, evaluate expressions or parse binary keys. Shadowing, templates, nonstandard comments, multiline strings and compound configuration values can cause missed or incorrect matches. The scanner rejects non-UTF-8 or NUL-containing input in these adapters and records invalid JSON as a coverage failure. The file limit is 4 MiB.

[The fixture tests](../internal/inventory/portable_test.go) include a match and a near miss per suffix, plus disclosure and input-boundary tests. This small corpus measures supported examples only. A representative labeled corpus is still needed to estimate real-world recall.
