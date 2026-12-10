# Conduktor Gateway migration tools

Small, practical tools to move Kafka workloads behind [Conduktor Gateway](https://docs.conduktor.io/gateway).

Each tool lives in its own folder, has its own README, and runs on its own.

## Tools

| Tool | From | What it migrates |
|------|------|------------------|
| [confluent-rbac-to-gateway-acl](confluent-rbac-to-gateway-acl/) | Confluent Platform | RBAC role bindings to Kafka ACLs on Gateway |

More sources, such as Amazon MSK and Apache Kafka, are planned.

## Contributing

Issues and pull requests are welcome. A new tool should:

- live in its own top-level folder named `<source>-<what>-to-gateway-<what>`
- include a README with requirements, usage, mapping rules and limitations
- support a dry run that changes nothing
- come with tests, run by CI

## License

[Apache 2.0](LICENSE)
