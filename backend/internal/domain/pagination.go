package domain

const (
	DefaultPageSize = 20
	MaxPageSize     = 100
)

// PageRequest specifies pagination bounds for list and search queries.
type PageRequest struct {
	Page      int
	PageSize  int
	PageToken string
}

// Normalize clamps Page and PageSize to safe defaults.
func (p PageRequest) Normalize() PageRequest {
	if p.Page <= 0 {
		p.Page = 1
	}
	if p.PageSize <= 0 {
		p.PageSize = DefaultPageSize
	}
	if p.PageSize > MaxPageSize {
		p.PageSize = MaxPageSize
	}
	return p
}

// Offset returns the SQL OFFSET for the normalized page request.
func (p PageRequest) Offset() int {
	n := p.Normalize()
	return (n.Page - 1) * n.PageSize
}

// Limit returns the SQL LIMIT for the normalized page request.
func (p PageRequest) Limit() int {
	return p.Normalize().PageSize
}

// PageResult captures pagination response metadata.
type PageResult struct {
	Page          int
	PageSize      int
	TotalCount    int64
	TotalPages    int
	NextPageToken string
}

// NewPageResult computes PageResult from a PageRequest and total row count.
func NewPageResult(req PageRequest, totalCount int64) PageResult {
	n := req.Normalize()
	totalPages := 0
	if totalCount > 0 {
		totalPages = int((totalCount + int64(n.PageSize) - 1) / int64(n.PageSize))
	}
	return PageResult{
		Page:       n.Page,
		PageSize:   n.PageSize,
		TotalCount: totalCount,
		TotalPages: totalPages,
	}
}
