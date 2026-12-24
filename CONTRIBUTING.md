# Contributing

Bug reports, false positives and new rules are welcome as [issues](https://github.com/H4xor-hash/Ammit/issues) or pull requests. [Development](docs/development.md) explains the
code and how to add a rule. Run `make check` before opening a pull request.

- **False positives:** include the rule ID and the log line, with addresses and anything private replaced.
- **New rules:** say where the indicator comes from and what legitimate software could match it.
- **Do not copy from ARTEX.** It is AGPL-3.0 and this project is Apache-2.0. Describe facts in your own words.
- Use addresses reserved for documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) in examples.

Contributions are accepted under the [Apache-2.0](LICENSE) licence.
