# FortiGate configuration coverage

## Test input profile

Four user-supplied FortiGate configuration backups were inspected as local test inputs. They cover FortiOS 7.4.13 build 2933 and 7.4.14 build 2949, FortiGate 100F and 3200F class devices, root and named VDOMs, and large multi-VDOM exports. The backups are not stored in this repository or the RAG corpus.

A sanitized synthetic fixture is committed under `tests/fixtures/`. It preserves representative FortiOS CLI syntax while using documentation-only IPv4 ranges and non-customer object names.

## Parser coverage

| Configuration section | Status |
|---|---|
| `config firewall policy` | Parsed across root and named VDOMs |
| `config firewall address` | Parsed |
| `config firewall address6` | Parsed |
| `config firewall addrgrp` | Parsed |
| `config firewall addr6grp` | Parsed |
| `config firewall service custom` | Parsed |
| `config firewall service group` | Parsed |
| Nested object groups | Static member expansion with cycle detection |
| Missing object members | Reported as unresolved |
| Multiline quoted automation scripts | Ignored by the object/policy scanners to avoid false configuration matches |

## Deliberate semantic boundaries

- Object attributes are preserved as vendor-native token arrays.
- Dynamic address objects, FQDN resolution, geography, ISDB, wildcard semantics and external connectors are not converted into static networks.
- Service port strings are preserved; protocol/port normalization is a separate analyzer.
- Policy order is preserved within the parsed policy section. Cross-VDOM order is not meaningful.
- No vendor defaults are inferred when a setting is absent.
- These parsers are offline and read-only; they do not connect to or modify firewalls.

## Regression command

```bash
pytest -q tests/test_fortigate_parser.py tests/test_fortigate_objects.py
```
