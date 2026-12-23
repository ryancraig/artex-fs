package db

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

// ChatMention is one catalog search result item.
type ChatMention struct {
	Kind        string `json:"kind"`
	ID          int64  `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// ChatMentionPage holds one cursor-paginated slice of chat mention results.
type ChatMentionPage struct {
	Items      []ChatMention `json:"items"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

// ErrInvalidChatMentionCursor reports a malformed or mismatched chat mention cursor.
const ErrInvalidChatMentionCursor = sentinelError("invalid pagination cursor; search again")

type chatMentionCursor struct {
	ID    int64  `json:"id"`
	Kind  string `json:"kind"`
	Exact bool   `json:"exact"`
	Scope string `json:"scope"`
	Query string `json:"query"`
}

// ValidChatMentionKind reports if kind is an allowed chat mention scope.
func ValidChatMentionKind(kind string) bool {
	switch kind {
	case "finding", "company", "asset", "endpoint", "ip", "app", "root_domain", "subdomain", "service":
		return true
	}
	return false
}

// SearchChatMentions returns the first page of catalog mentions for kind and query.
func (d *DB) SearchChatMentions(ctx context.Context, kind, query string) ([]ChatMention, error) {
	assert.That(ctx != nil, "context must not be nil")
	assert.That(d != nil, "DB must not be nil")
	page, err := d.SearchChatMentionsPage(ctx, kind, query, "")
	return page.Items, err
}

func decodeChatMentionCursor(cursor, kind, query string) (chatMentionCursor, error) {
	var after chatMentionCursor
	if cursor == "" {
		return after, nil
	}
	if len(cursor) > 2048 {
		return after, ErrInvalidChatMentionCursor
	}
	blob, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || json.Unmarshal(blob, &after) != nil || after.ID <= 0 ||
		!ValidChatMentionKind(after.Kind) || after.Scope != kind || after.Query != query {
		return after, ErrInvalidChatMentionCursor
	}
	return after, nil
}

func encodeChatMentionCursor(last ChatMention, kind, query string) (string, error) {
	blob, err := json.Marshal(chatMentionCursor{
		ID:    last.ID,
		Kind:  last.Kind,
		Exact: strconv.FormatInt(last.ID, 10) == query,
		Scope: kind,
		Query: query,
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(blob), nil
}

const searchChatMentionsQuery = `
SELECT kind, id, left(label, 160), left(description, 240) FROM (
 (SELECT 'finding' AS kind, id, COALESCE(NULLIF(name,''), vulnclass) AS label,
         concat_ws(' · ', severity, status, left(summary, 160)) AS description
  FROM findings WHERE ($1='' OR $1='finding') AND
    ($2='' OR id::text=$2 OR concat_ws(' ',name,vulnclass,summary) ILIKE $3)
    AND ($4::bigint=0 OR (id::text=$2)<$6 OR ((id::text=$2)=$6 AND (id<$4 OR (id=$4 AND 'finding'>$5))))
  ORDER BY (id::text=$2) DESC, id DESC LIMIT 21)
 UNION ALL
 (SELECT 'company', id, name, nkey FROM companies
  WHERE ($1='' OR $1='company') AND ($2='' OR id::text=$2 OR name ILIKE $3 OR nkey ILIKE $3)
    AND ($4::bigint=0 OR (id::text=$2)<$6 OR ((id::text=$2)=$6 AND (id<$4 OR (id=$4 AND 'company'>$5))))
  ORDER BY (id::text=$2) DESC, id DESC LIMIT 21)
 UNION ALL
 (SELECT type, id,
    CASE WHEN type='endpoint' THEN concat_ws(' ',NULLIF(method,''),url)
         ELSE COALESCE(NULLIF(app_name,''),NULLIF(url,''),NULLIF(domain,''),NULLIF(ip,''),NULLIF(bundle_id,''),'Asset #'||id::text) END,
    concat_ws(' · ',type,NULLIF(page_title,''),NULLIF(service_name,''),NULLIF(bundle_id,''),NULLIF(ip,''),port::text)
  FROM assets WHERE ($1='' OR $1='asset' OR type=$1) AND
    ($2='' OR id::text=$2 OR concat_ws(' ',domain,root_domain,ip,url,app_name,bundle_id,page_title,service_name,method) ILIKE $3)
    AND ($4::bigint=0 OR (id::text=$2)<$6 OR ((id::text=$2)=$6 AND (id<$4 OR (id=$4 AND type>$5))))
  ORDER BY (id::text=$2) DESC, id DESC LIMIT 21)
) matches ORDER BY (id::text=$2) DESC, id DESC, kind LIMIT 21`

// SearchChatMentionsPage returns one keyset-paginated slice of catalog mentions.
func (d *DB) SearchChatMentionsPage(ctx context.Context, kind, query, cursor string) (page ChatMentionPage, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	page = ChatMentionPage{Items: make([]ChatMention, 0)}
	if kind != "" && !ValidChatMentionKind(kind) {
		return page, fmt.Errorf("unsupported reference type")
	}
	after, err := decodeChatMentionCursor(cursor, kind, query)
	if err != nil {
		return page, err
	}
	pattern := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(query) + "%"
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.QueryContext(ctx, searchChatMentionsQuery, kind, query, pattern, after.ID, after.Kind, after.Exact)
	if err != nil {
		return page, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var item ChatMention
		if scanErr := rows.Scan(&item.Kind, &item.ID, &item.Label, &item.Description); scanErr != nil {
			return page, scanErr
		}
		page.Items = append(page.Items, item)
	}
	if rowErr := rows.Err(); rowErr != nil {
		return page, rowErr
	}
	if len(page.Items) > 20 {
		page.Items = page.Items[:20]
		next, encErr := encodeChatMentionCursor(page.Items[19], kind, query)
		if encErr != nil {
			return page, encErr
		}
		page.NextCursor = next
	}
	return page, nil
}
