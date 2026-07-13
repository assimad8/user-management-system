package dto

/*
PaginationResponse wraps any list response with the metadata a
fronend needs to build pagination controls - totla count
(to know how many pages exists), and limit/offset that produce this
page (so the frontend can echo them back correctly on the next
request).
*/
type PaginatedResponse[T any] struct {
	Data   []T `json:"data"`
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}
