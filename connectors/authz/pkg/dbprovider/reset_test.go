package dbprovider

// resetForTest empties the registries and returns a function that restores
// them, so each test starts without the providers other tests registered.
func resetForTest() func() {
	mu.Lock()
	savedProviders, savedFilters := providers, listFilters
	providers, listFilters = map[string]Provider{}, map[string]ListFilters{}
	mu.Unlock()
	return func() {
		mu.Lock()
		providers, listFilters = savedProviders, savedFilters
		mu.Unlock()
	}
}
