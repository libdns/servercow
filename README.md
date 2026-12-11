# libdns/servercow

[![Go Reference](https://pkg.go.dev/badge/github.com/libdns/servercow.svg)](https://pkg.go.dev/github.com/libdns/servercow)

This package implements the [libdns](https://github.com/libdns/libdns) interfaces for [Servercow](https://servercow.de), allowing DNS records to be managed via the Servercow DNS API.

## Authentication

The Servercow DNS API uses username/password authentication passed in request headers. See [Servercow docs](https://wiki.servercow.de/en/domains/dns_api/api-syntax/) for more info.

## Usage

```go
import "github.com/libdns/servercow"

provider := servercow.Provider{
    Username: "your-username",
    Password: "your-password",
}
```

## Supported record types

A, AAAA, CNAME, TXT, MX, CAA, TLSA, SRV, SSHFP, SMIMEA, HTTPS, SVCB

## Notes

- All supported types except CNAME accept multiple content values under one (name, type) key. `AppendRecords` performs a read-modify-write to preserve existing values; `SetRecords` replaces the whole set.
- CNAME is limited to one value per (name, type) pair. `SetRecords` and `AppendRecords` return an error when more than one CNAME value is supplied for one pair.
- `DeleteRecords` removes exactly the given value from a multi-value record and leaves the other values and their TTL untouched; values that are already absent are ignored. For CNAME, or when a record carries no data, the whole (name, type) record is removed.
- The API validates owner names per type: names containing `_` are rejected for A, AAAA, MX, CAA and SSHFP, while TXT, CNAME, TLSA, SRV, SMIMEA, HTTPS and SVCB names may contain underscores (e.g. `_25._tcp` or `_sip._tcp`).
- TTL defaults to 120 seconds and must be between 1 and 604800.
- Zone listing is not supported (no API endpoint).
