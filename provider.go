// Package servercow implements a libdns provider for the Servercow DNS API.
//
// The Servercow DNS API is documented at:
// https://wiki.servercow.de/en/domains/dns_api/api-syntax/
//
// Authentication uses a username and password created in the Servercow customer
// portal under "DNS API".
//
// Supported record types are A, AAAA, CNAME, TXT, MX, CAA, TLSA, SRV, SSHFP,
// SMIMEA, HTTPS and SVCB.
//
// The Servercow API accepts multiple content values (a JSON array) under one
// (name, type) key for every supported type except CNAME, which can only have
// one value. SetRecords and AppendRecords return an error if more than one
// value is supplied for CNAME.
//
// Note on AppendRecords: it performs a read-modify-write to preserve existing
// values for every type except CNAME, where it behaves identically to
// SetRecords because the Servercow API stores only one value per (name, type)
// pair and does not distinguish between create and update.
//
// The API validates owner names per type: names containing "_" are rejected
// for A, AAAA, MX, CAA and SSHFP, while TXT, CNAME, TLSA, SRV, SMIMEA, HTTPS
// and SVCB names may contain underscores (e.g. _25._tcp or _sip._tcp).
package servercow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

// Provider implements the libdns DNS provider interfaces for Servercow.
type Provider struct {
	// Username is the Servercow DNS API username.
	Username string `json:"username"`
	// Password is the Servercow DNS API password.
	Password string `json:"password"`

	once   sync.Once
	cached *client
	// baseURL overrides the API endpoint in tests; nil uses the production URL.
	baseURL *url.URL
}

// getClient returns the shared API client, initialising it once.
func (p *Provider) getClient() *client {
	p.once.Do(func() {
		p.cached = newClient(p.Username, p.Password)
		if p.baseURL != nil {
			p.cached.baseURL = p.baseURL
		}
	})
	return p.cached
}

// singleValueTypes lists the record types that store only one content value per
// (name, type) pair. The Servercow API accepts arrays for every other supported
// type; CNAME is the only single-value type.
var singleValueTypes = map[string]bool{
	"CNAME": true,
}

// GetRecords returns all DNS records for the given zone.
// zone must be a fully-qualified domain name with a trailing dot (e.g. "example.com.").
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	c := p.getClient()
	bareZone := strings.TrimSuffix(zone, ".")

	recs, err := c.getRecords(ctx, bareZone)
	if err != nil {
		return nil, fmt.Errorf("servercow: GetRecords %s: %w", zone, err)
	}

	var result []libdns.Record
	for _, r := range recs {
		result = append(result, toLibdnsRecords(r)...)
	}
	return result, nil
}

// AppendRecords adds records to the zone. It reads existing values first and
// merges the new ones, except for CNAME where it behaves like SetRecords.
//
// When merging into an existing record, the TTL of the existing record is
// preserved (the caller-supplied TTL is ignored). This is intentional: the
// Servercow API stores one TTL per (name, type) pair, and changing it while
// appending a value would be a surprising side effect.
func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	// Reject multiple values for a single-value type before issuing any request:
	// the API stores only one CNAME value, so later ones would silently win.
	if err := checkSingleValueDuplicates("AppendRecords", zone, recs); err != nil {
		return nil, err
	}

	c := p.getClient()
	bareZone := strings.TrimSuffix(zone, ".")

	existing, err := c.getRecords(ctx, bareZone)
	if err != nil {
		return nil, fmt.Errorf("servercow: AppendRecords get existing %s: %w", zone, err)
	}

	var appended []libdns.Record
	for _, rec := range recs {
		rr := rec.RR()
		name := toServercowName(rr.Name, zone)
		typ := strings.ToUpper(rr.Type)

		toPost := record{
			Name: name,
			Type: typ,
			TTL:  int(rr.TTL.Seconds()),
		}

		if !singleValueTypes[typ] {
			// merge: keep existing values and add new one; preserve existing TTL
			existingRec := findRecord(existing, name, typ)
			if existingRec != nil {
				toPost.Content = append(make(value, 0, len(existingRec.Content)), existingRec.Content...)
				toPost.TTL = existingRec.TTL
			}
			if !containsValue(toPost.Content, rr.Data) {
				toPost.Content = append(toPost.Content, rr.Data)
			}
		} else {
			toPost.Content = value{rr.Data}
		}

		if err := c.createUpdateRecord(ctx, bareZone, toPost); err != nil {
			return nil, fmt.Errorf("servercow: AppendRecords %s %s: %w", rr.Type, rr.Name, err)
		}
		if !singleValueTypes[typ] {
			// Keep the in-memory view current so later records in this batch
			// merge with the values appended above instead of overwriting them.
			if existingRec := findRecord(existing, name, typ); existingRec != nil {
				existingRec.Content = toPost.Content
			} else {
				existing = append(existing, toPost)
			}
		}
		appended = append(appended, rec)
	}
	return appended, nil
}

// SetRecords sets records in the zone, creating or replacing as needed.
// For a given (name, type) pair, any previous content is fully replaced.
//
// Only CNAME is limited to one value for a given (name, type) pair. SetRecords
// returns an error if multiple CNAME values are supplied for one pair instead
// of letting the API reject the request.
func (p *Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	// Reject multiple values for a single-value type before issuing any request:
	// the API stores only one CNAME value and would reject an array.
	if err := checkSingleValueDuplicates("SetRecords", zone, recs); err != nil {
		return nil, err
	}

	c := p.getClient()
	bareZone := strings.TrimSuffix(zone, ".")

	// Group by canonical (name, type) so multi-value types are posted as a
	// single record. The first spelling of the name is used on the wire.
	grouped := make(map[recordKey][]libdns.Record)
	postName := make(map[recordKey]string)
	var order []recordKey
	for _, rec := range recs {
		rr := rec.RR()
		k := recordKeyFor(zone, rr)
		if _, exists := grouped[k]; !exists {
			order = append(order, k)
			postName[k] = toServercowName(rr.Name, zone)
		}
		grouped[k] = append(grouped[k], rec)
	}

	var set []libdns.Record
	for _, k := range order {
		group := grouped[k]
		toPost := record{
			Name: postName[k],
			Type: k.typ,
		}
		for i, rec := range group {
			rr := rec.RR()
			if i == 0 {
				toPost.TTL = int(rr.TTL.Seconds())
			}
			toPost.Content = append(toPost.Content, rr.Data)
		}

		if err := c.createUpdateRecord(ctx, bareZone, toPost); err != nil {
			return nil, fmt.Errorf("servercow: SetRecords %s %s: %w", k.typ, toLibdnsName(postName[k]), err)
		}
		set = append(set, group...)
	}
	return set, nil
}

// DeleteRecords removes records from the zone.
//
// The Servercow API can delete individual values of a multi-value record, so
// the provider deletes exactly the given value and leaves the other values and
// their TTL untouched. Values that are already absent are ignored (the API
// answers HTTP 404). For CNAME, or when a record carries no data, the whole
// (name, type) record is removed, which is idempotent.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	c := p.getClient()
	bareZone := strings.TrimSuffix(zone, ".")

	var deleted []libdns.Record
	for _, rec := range recs {
		rr := rec.RR()
		name := toServercowName(rr.Name, zone)
		typ := strings.ToUpper(rr.Type)

		if singleValueTypes[typ] || rr.Data == "" {
			if err := c.deleteRecord(ctx, bareZone, record{Name: name, Type: typ}); err != nil {
				return nil, fmt.Errorf("servercow: DeleteRecords %s %s: %w", rr.Type, name, err)
			}
		} else {
			err := c.deleteRecord(ctx, bareZone, record{Name: name, Type: typ, Content: value{rr.Data}})
			var apiErr *apiError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				// The value is already gone; deletion is idempotent.
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("servercow: DeleteRecords %s %s: %w", rr.Type, name, err)
			}
		}
		deleted = append(deleted, rec)
	}
	return deleted, nil
}

// recordKey identifies a record set by its canonical Servercow name and type.
// DNS names are case-insensitive and the API uses upper-case type names, so
// grouping and validation normalise both.
type recordKey struct {
	name string // lower-case, zone-relative; "" is the apex
	typ  string // upper-case
}

// recordKeyFor returns the canonical key for a libdns record.
func recordKeyFor(zone string, rr libdns.RR) recordKey {
	return recordKey{
		name: strings.ToLower(toServercowName(rr.Name, zone)),
		typ:  strings.ToUpper(rr.Type),
	}
}

// checkSingleValueDuplicates returns an error if recs contains more than one
// value for the same canonical (name, type) pair of a single-value type.
// It runs before any HTTP request so callers fail fast and atomically.
func checkSingleValueDuplicates(method, zone string, recs []libdns.Record) error {
	counts := make(map[recordKey]int)
	var order []recordKey
	for _, rec := range recs {
		k := recordKeyFor(zone, rec.RR())
		if counts[k] == 0 {
			order = append(order, k)
		}
		counts[k]++
	}
	for _, k := range order {
		if singleValueTypes[k.typ] && counts[k] > 1 {
			return fmt.Errorf("servercow: %s %s %s: type supports only one value per name and type (got %d)", method, k.typ, toLibdnsName(k.name), counts[k])
		}
	}
	return nil
}

// toServercowName converts a libdns record name to the Servercow API name format.
// libdns uses "@" for the zone apex; Servercow uses an empty string.
// libdns names are relative to the zone; Servercow names are also relative.
func toServercowName(name, zone string) string {
	if name == "@" || name == "" {
		return ""
	}
	bareZone := strings.TrimSuffix(zone, ".")
	// Names may arrive as absolute FQDNs (defensive): strip the trailing dot
	// and, case-insensitively, the zone suffix if present.
	name = strings.TrimSuffix(name, ".")
	if strings.EqualFold(name, bareZone) {
		return ""
	}
	if suffix := "." + bareZone; len(name) > len(suffix) && strings.EqualFold(name[len(name)-len(suffix):], suffix) {
		return name[:len(name)-len(suffix)]
	}
	return name
}

// toLibdnsName converts a Servercow API name to a libdns record name.
// Servercow uses "" for the zone apex; libdns uses "@".
func toLibdnsName(name string) string {
	if name == "" {
		return "@"
	}
	return name
}

// toLibdnsRecords converts a Servercow record to one or more libdns.Record values.
// Multi-value types (TXT, CAA, TLSA, SVCB, HTTPS) produce one libdns.Record per content value.
// Servercow record names are already zone-relative, so no zone stripping is needed.
func toLibdnsRecords(r record) []libdns.Record {
	name := toLibdnsName(r.Name)
	ttl := time.Duration(r.TTL) * time.Second

	var records []libdns.Record
	for _, content := range r.Content {
		records = append(records, libdns.RR{
			Name: name,
			Type: r.Type,
			TTL:  ttl,
			Data: content,
		})
	}
	return records
}

// findRecord searches a slice of records for one matching name and type.
// Comparisons are case-insensitive because DNS names and type names are.
func findRecord(records []record, name, typ string) *record {
	for i := range records {
		if strings.EqualFold(records[i].Name, name) && strings.EqualFold(records[i].Type, typ) {
			return &records[i]
		}
	}
	return nil
}

// containsValue reports whether s is in v.
func containsValue(v value, s string) bool {
	for _, item := range v {
		if item == s {
			return true
		}
	}
	return false
}

// Interface guards — compile-time checks that Provider implements the libdns interfaces.
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
